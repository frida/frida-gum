if host_os == 'macos'
  subdir('swiftapiresolver')
endif

core_sources = [
  'tls.c',
  'controlflowgraph.c',
  'cloak.c',
  'memory.c',
  'processmemory.c',
  'process.c',
  'threadregistry.c',
  'moduleregistry.c',
  'pemodule.c',
  'machomodule.c',
  'symbolutil.c',
  'apiresolver.c',
  'backtracer.c',
  'interceptor.c',
  'interceptor-callbacklistener.c',
  'interceptor-functiondatalistener.c',
  'cmodule.c',
  'memoryaccessmonitor.c',
  'arch-x86' / 'x86writer.c',
  'arch-x86' / 'x86relocator.c',
  'arch-arm' / 'armwriter.c',
  'arch-arm' / 'armrelocator.c',
  'arch-arm' / 'thumbwriter.c',
  'arch-arm' / 'thumbrelocator.c',
  'arch-arm64' / 'arm64writer.c',
  'arch-arm64' / 'arm64relocator.c',
]

core_c_args = []
core_objc_args = []

if cc.get_argument_syntax() == 'msvc'
  core_c_args += '/Gy-'
endif

if cc.has_argument('-mno-outline')
  core_c_args += '-mno-outline'
  core_objc_args += '-mno-outline'
endif

if host_os_family in ['windows', 'darwin', 'linux']
  core_sources += 'mapper.c'
endif

if host_os_family == 'windows'
  mapper_victim = executable('gum-tests-mapper-victim', 'mapper-victim.c')
  core_c_args += '-DGUM_TESTS_MAPPER_VICTIM="' + mapper_victim.full_path() + '"'
endif

if host_os_family == 'darwin'
  core_sources += [
    'exceptor-darwin.c',
    'interceptor-darwin.c',
    'unwindbroker-darwin.c',
    'machomapper.c',
  ]

  mapper_unwind_target = shared_library('gum-tests-mapper-unwind-target',
    'mapper-unwind-target.c',
  )
  core_c_args += '-DGUM_TESTS_MAPPER_UNWIND_TARGET="' + mapper_unwind_target.full_path() + '"'

  mapper_tlv_target = shared_library('gum-tests-mapper-tlv-target',
    'mapper-tlv-target.c',
  )
  core_c_args += '-DGUM_TESTS_MAPPER_TLV_TARGET="' + mapper_tlv_target.full_path() + '"'
endif

if host_os == 'android'
  core_sources += [
    'interceptor-android.c',
  ]
endif

if host_arch in ['x86', 'x86_64']
  core_sources += [
    'arch-x86' / 'x86reader.c',
    'arch-x86' / 'stalker-x86.c',
    'stalker-cache.c',
  ]
  if host_os == 'macos'
    core_sources += [
      'arch-x86' / 'stalker-x86-macos.m',
    ]
  endif
endif

if host_arch == 'arm'
  core_sources += [
    'arch-arm' / 'armreader.c',
    'arch-arm' / 'interceptor-arm.c',
    'arch-arm' / 'stalker-arm.c',
    'arch-arm' / 'thumbreader.c',
    'stalker-cache.c',
  ]
endif

if host_arch == 'arm64'
  core_sources += [
    'arch-arm64' / 'arm64reader.c',
    'arch-arm64' / 'interceptor-arm64.c',
    'arch-arm64' / 'stalker-arm64.c',
    'stalker-cache.c',
  ]
  if host_os_family == 'darwin'
    core_sources += [
      'arch-arm64' / 'stalker-arm64-darwin.m',
    ]
  endif
  if host_os == 'macos'
    core_sources += [
      'arch-arm64' / 'stalker-arm64-macos.m',
    ]
  endif
endif

core_link_with = []

if host_os_family == 'linux' and host_arch in ['x86', 'x86_64', 'arm64']
  core_exceptions_sources = ['arch-x86/stalker-x86-exceptions.cpp']

  if host_arch == 'arm64'
    core_sources += [
      'unwindbroker-linux.c',
    ]
    core_exceptions_sources += ['unwindbroker-linux-exceptions.cpp']
  endif

  gum_tests_core_exceptions = static_library('gum-tests-core-exceptions',
    core_exceptions_sources,
    include_directories: test_incdirs,
    dependencies: [gum_dep],
    override_options: ['cpp_eh=default'],
  )
  core_link_with += gum_tests_core_exceptions
endif

gum_tests_core = static_library('gum-tests-core', core_sources,
  c_args: core_c_args,
  objc_args: core_objc_args,
  include_directories: test_incdirs,
  dependencies: [gum_dep, lzma_dep],
  link_with: core_link_with,
)
