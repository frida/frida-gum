mapper_target_c_args = []
mapper_target_link_args = []
if host_os_family == 'windows'
  if cc.get_argument_syntax() == 'msvc'
    mapper_target_link_args += '/FILEALIGN:4096'
  else
    mapper_target_link_args += '-Wl,--file-alignment=4096'
  endif
endif
if host_os_family == 'darwin'
  mapper_target_c_args += '-fno-register-global-dtors-with-atexit'
endif
if host_os == 'android'
  mapper_target_c_args += '-fno-emulated-tls'
  mapper_target_link_args += [
    '-Wl,--unresolved-symbols=ignore-all',
    '-Wl,--pack-dyn-relocs=relr',
  ]
endif
if host_os_family in ['windows', 'darwin', 'linux']
  shared_library('mapper-target', 'mapper-target.c',
    name_prefix: '',
    c_args: mapper_target_c_args,
    link_args: mapper_target_link_args,
  )
endif

if host_os_family != 'windows'
  test_function_filenames = []

  test_function_libraries = [
    'targetfunctions',
    'specialfunctions',
  ]

  if host_os_family == 'darwin'
    shlib_extension = 'dylib'
  else
    shlib_extension = 'so'
  endif

  if host_machine.endian() == 'big'
    if host_abi == 'arm' or host_abi == 'armhf'
      host_abi = 'armbe8'
    elif host_abi == 'arm64'
      host_abi = 'arm64be'
    endif
  endif

  foreach l : test_function_libraries
    name = '@0@-@1@-@2@.@3@'.format(l, host_os, host_abi, shlib_extension)
    test_function_filenames += [name]
  endforeach

  if host_os == 'linux' and host_arch == 'x86_64'
    test_function_filenames += [
      'module-registry-target-relocated-phdr-linux-x86_64.so',
    ]
  endif

  test_data = custom_target('gum-tests-data',
    input: test_function_filenames,
    output: test_function_filenames,
    command: ['cp', '@INPUT@', '@OUTDIR@'],
  )
  test_data_deps = [test_data]
  test_data_stamp = custom_target('gum-tests-data-stamp',
    input: test_data_deps,
    output: '.stamp',
    command: ['touch', '@OUTPUT@'],
  )

  prebuiltcmodule_link_args = []
  if host_is_prospero
    prebuiltcmodule_link_args += '-Wl,--unresolved-symbols=ignore-all'
  endif

  shared_module('prebuiltcmodule', 'prebuiltcmodule.c',
    name_prefix: '',
    link_args: prebuiltcmodule_link_args,
  )

  shared_module('module-registry-target', 'module-registry-target.c',
    name_prefix: '',
  )

  if host_os == 'freebsd'
    nonzero_vaddr = '0x40000000'
  else
    nonzero_vaddr = '0x400000'
  endif
  nonzero_vaddr_link_args = cc.first_supported_link_argument(
    '-Wl,-Ttext-segment=' + nonzero_vaddr,
    '-Wl,--image-base=' + nonzero_vaddr,
  )
  if ((host_os in ['linux', 'freebsd'] or host_os_family == 'qnx') and
      nonzero_vaddr_link_args.length() > 0)
    shared_module('module-registry-target-nonzero-vaddr',
      'module-registry-target.c',
      name_prefix: '',
      link_args: nonzero_vaddr_link_args,
    )
  endif
else
  test_data_stamp = []
endif

module_registry_dependency = shared_library('module-registry-dependency',
  'module-registry-dependency.c',
  name_prefix: '',
)
shared_module('module-registry-dependent', 'module-registry-dependent.c',
  name_prefix: '',
  link_with: module_registry_dependency,
)
if host_os_family == 'linux'
  shared_module('module-registry-unlinkable', 'module-registry-unlinkable.c',
    name_prefix: '',
    link_with: module_registry_dependency,
  )
  shared_module('module-registry-dependent-sysv-hash',
    'module-registry-dependent.c',
    name_prefix: '',
    link_with: module_registry_dependency,
    link_args: '-Wl,--hash-style=sysv',
  )
endif

if cc.get_argument_syntax() == 'msvc'
  stalker_cache_target_link_args = '/DEBUG:NONE'
elif host_os_family == 'windows'
  stalker_cache_target_link_args = '-Wl,--strip-debug'
elif host_os_family in ['linux', 'freebsd', 'qnx']
  stalker_cache_target_link_args = '-Wl,--build-id=none'
endif
shared_module('stalker-cache-target', 'stalker-cache-target.c',
  name_prefix: '',
)
if host_os_family in ['windows', 'linux', 'freebsd', 'qnx']
  shared_module('stalker-cache-target-without-build-id',
    'stalker-cache-target.c',
    name_prefix: '',
    link_args: stalker_cache_target_link_args,
  )
endif

if host_os_family == 'freebsd' and not host_is_prospero
  shared_module('stalker-static-tls', 'stalker-static-tls.c',
    name_prefix: '',
    c_args: '-DSTALKER_STATIC_TLS_SIZE=64',
  )
  shared_module('stalker-static-tls-filler', 'stalker-static-tls.c',
    name_prefix: '',
    c_args: '-DSTALKER_STATIC_TLS_SIZE=112',
  )
endif

shared_module('module-observer-target', 'module-observer-target.c',
  name_prefix: '',
)

if host_os_family == 'darwin'
  shared_module('symbolutil-target', 'symbolutil-target.c',
    name_prefix: '',
  )
endif

shared_module('stalker-workload', 'stalker-workload.c',
  name_prefix: '',
  dependencies: [lzma_dep],
)

if host_os_family == 'windows'
  executable('module-registry-program', 'module-registry-program.c')
  executable('module-registry-exiter', 'module-registry-exiter.c',
    dependencies: [gum_dep],
  )
  executable('gumtls-exiter', 'gumtls-exiter.c',
    dependencies: [gum_dep],
  )
endif

if host_os_family == 'windows' or host_os == 'linux'
  executable('module-registry-racer', 'module-registry-racer.c',
    dependencies: [gum_dep],
  )
endif
