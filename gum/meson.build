gnome = import('gnome')

gum_headers = [
  'gum.h',
  'gumapiresolver.h',
  'gumbacktracer.h',
  'gumcontrolflowgraph.h',
  'gumcloak.h',
  'gumcodeallocator.h',
  'gumcodesegment.h',
  'gumdarwingrafter.h',
  'gumdefs.h',
  'gumelfmodule.h',
  'gumelfmoduleresolver.h',
  'gumevent.h',
  'gumeventsink.h',
  'gumexceptor.h',
  'gumunwindbroker.h',
  'gumfunction.h',
  'gumheapapi.h',
  'guminterceptor.h',
  'guminvocationcontext.h',
  'guminvocationlistener.h',
  'gumkernel.h',
  'gumlibc.h',
  'gummachomodule.h',
  'gummapper.h',
  'gummemory.h',
  'gummemoryaccessmonitor.h',
  'gummemorymap.h',
  'gummetalarray.h',
  'gummetalhash.h',
  'gummodule.h',
  'gummoduleapiresolver.h',
  'gummodulemap.h',
  'gummoduleregistry.h',
  'gummoduleresolver.h',
  'gumnativemoduleresolver.h',
  'gumnativeprocessmemory.h',
  'gumpemodule.h',
  'gumprintf.h',
  'gumprocess.h',
  'gumprocessmemory.h',
  'gumreturnaddress.h',
  'gumspinlock.h',
  'gumstalker.h',
  'gumswiftapiresolver.h',
  'gumsymbolutil.h',
  'gumsysinternals.h',
  'gumthreadregistry.h',
  'gumtls.h',
  'gumcmodule.h',
]

gum_sources = [
  'gum.c',
  'gumapiresolver.c',
  'gumbacktracer.c',
  'gumcontrolflowgraph.c',
  'gumcloak.c',
  'gumcodeallocator.c',
  'gumcodesegment.c',
  'gumdarwingrafter.c',
  'gumelfmodule.c',
  'gumelfmoduleresolver.c',
  'gumelfwriter.c',
  'gumexceptor.c',
  'gumunwindbroker.c',
  'gumeventsink.c',
  'gumheapapi.c',
  'guminterceptor.c',
  'guminvocationcontext.c',
  'guminvocationlistener.c',
  'gumkernel.c',
  'gumleb.c',
  'gumlibc.c',
  'gummachomodule.c',
  'gummapper.c',
  'gummemory.c',
  'gummemoryaccessmonitor.c',
  'gummemorymap.c',
  'gummetalarray.c',
  'gummetalhash.c',
  'gummoduleapiresolver.c',
  'gummodulemap.c',
  'gumprintf.c',
  'gumprocess.c',
  'gumprocessmemory.c',
  'gumthreadregistry.c',
  'gummodule.c',
  'gummodulefacade.c',
  'gummoduleregistry.c',
  'gummoduleresolver.c',
  'gumnativemoduleresolver.c',
  'gumnativeprocessmemory.c',
  'gumpemodule.c',
  'gumreturnaddress.c',
  'gumspinlock.c',
  'gumstalker.c',
  'gumswiftapiresolver.c',
  'gumsymbolutil.c',
  'arch-x86' / 'gumx86writer.c',
  'arch-x86' / 'gumx86relocator.c',
  'arch-x86' / 'gumx86reader.c',
  'arch-arm' / 'gumarmwriter.c',
  'arch-arm' / 'gumarmrelocator.c',
  'arch-arm' / 'gumthumbwriter.c',
  'arch-arm' / 'gumthumbrelocator.c',
  'arch-arm' / 'gumarmreg.c',
  'arch-arm64' / 'gumarm64writer.c',
  'arch-arm64' / 'gumarm64relocator.c',
  'arch-mips' / 'gummipswriter.c',
  'arch-mips' / 'gummipsrelocator.c',
  'gumcmodule.c',
]

gum_backend_headers = []

if host_os_family == 'windows'
  gum_backend_headers += [
    'backend-windows' / 'include' / 'gum' / 'gumwindows.h',
    'backend-windows' / 'include' / 'gum' / 'gumwindowsmoduleresolver.h',
    'backend-dbghelp' / 'include' / 'gum' / 'gumdbghelp.h',
    'backend-dbghelp' / 'include' / 'gum' / 'gumdbghelpbacktracer.h',
  ]
  gum_sources += [
    'backend-windows' / 'gumexceptor-windows.c',
    'backend-windows' / 'gummemory-windows.c',
    'backend-windows' / 'gummemoryaccessmonitor-windows.c',
    'backend-windows' / 'gumprocess-windows.c',
    'backend-windows' / 'gumthreadregistry-windows.c',
    'backend-windows' / 'gummoduleregistry-windows.c',
    'backend-windows' / 'gummodule-windows.c',
    'backend-windows' / 'gumwindowsmoduleresolver.c',
    'backend-windows' / 'gumpemapper.c',
    'backend-windows' / 'gumtls-windows.c',
    'gumstalkercache.c',
    'backend-windows' / 'gumstalkercache-windows.c',
    'backend-dbghelp' / 'gumdbghelp.c',
    'backend-dbghelp' / 'gumdbghelpbacktracer.c',
    'backend-dbghelp' / 'gumsymbolutil-dbghelp.c',
  ]
  if host_arch in ['x86_64', 'arm64']
    gum_sources += 'backend-windows' / 'gumunwindbroker-windows.c'
  endif
elif host_os_family != 'none'
  gum_sources += [
    'backend-posix' / 'gummemoryaccessmonitor-posix.c',
  ]
endif

if host_os_family == 'darwin'
  gum_backend_headers += [
    'backend-darwin' / 'include' / 'gum' / 'gumdarwin.h',
    'backend-darwin' / 'include' / 'gum' / 'gumdarwinbacktracer.h',
    'backend-darwin' / 'include' / 'gum' / 'gumdarwinsymbolicator.h',
    'backend-darwin' / 'include' / 'gum' / 'gumdarwinmoduleresolver.h',
  ]
  gum_sources += [
    'backend-darwin' / 'gumobjcapiresolver.c',
    'backend-darwin' / 'gumobjcdisposeclasspairmonitor.c',
    'backend-darwin' / 'gumdarwinbacktracer.c',
    'backend-darwin' / 'gumsymbolutil-darwin.c',
    'backend-darwin' / 'gumdarwinsymbolicator.c',
    'backend-darwin' / 'gumkernel-darwin.c',
    'backend-darwin' / 'gumtls-darwin.c',
    'backend-darwin' / 'gummemory-darwin.c',
    'backend-darwin' / 'gumprocess-darwin.c',
    'backend-darwin' / 'gumthreadregistry-darwin.c',
    'backend-darwin' / 'gummoduleregistry-darwin.c',
    'backend-darwin' / 'gummodule-darwin.c',
    'backend-posix' / 'gumexceptor-posix.c',
    'backend-darwin' / 'gumunwindbroker-darwin.c',
    'backend-darwin' / 'gummachomapper.c',
    'backend-darwin' / 'gumdarwinmoduleresolver.c',
    'gumstalkercache.c',
    'gummachowriter.c',
    'backend-darwin' / 'gumstalkercache-darwin.c',
    'backend-posix' / 'gumstalkercache-posix.c',
  ]
  if have_ptrauth
    gum_sources += 'backend-posix' / 'gumexceptor-arm64e.S'
  endif
  if host_os in ['macos', 'ios', 'tvos']
    if have_jailbreak
      gum_sources += [
        'backend-darwin' / 'gumcodesegment-darwin.c',
        'backend-darwin' / 'substratedclient.c',
      ]
    endif
  endif
endif

if host_os_family == 'linux'
  gum_backend_headers += [
    'backend-linux' / 'include' / 'gum' / 'gumlinux.h',
  ]
  gum_sources += [
    'backend-linux' / 'gummemory-linux.c',
    'backend-posix' / 'gummemory-posix.c',
    'backend-linux' / 'gumprocess-linux.c',
    'backend-linux' / 'gumthreadregistry-linux.c',
    'backend-linux' / 'gummoduleregistry-linux.c',
    'backend-linux' / 'gummodule-linux.c',
    'backend-posix' / 'gumtls-posix.c',
    'backend-posix' / 'gumexceptor-posix.c',
    'backend-linux' / 'gumunwindbroker-linux.c',
    'gumstalkercache.c',
    'backend-elf' / 'gumstalkercache-elf.c',
    'backend-posix' / 'gumstalkercache-posix.c',
  ]
  if host_os == 'android'
    gum_backend_headers += [
      'backend-linux' / 'include' / 'gum' / 'gumandroid.h',
    ]
    gum_sources += [
      'backend-linux' / 'gumandroid.c',
    ]
  endif
endif

if host_os_family == 'freebsd'
  gum_backend_headers += [
    'backend-freebsd' / 'include' / 'gum' / 'gumfreebsd.h',
  ]
  gum_sources += [
    'backend-freebsd' / 'gummemory-freebsd.c',
    'backend-posix' / 'gummemory-posix.c',
    'backend-freebsd' / 'gumprocess-freebsd.c',
    'backend-freebsd' / 'gumthreadregistry-freebsd.c',
    'backend-freebsd' / 'gummodule-freebsd.c',
  ]
  if not host_is_prospero
    gum_sources += 'backend-freebsd' / 'gumstatictls-freebsd.c'
  endif
  gum_sources += [
    'backend-posix' / 'gumtls-posix.c',
    'backend-posix' / 'gumexceptor-posix.c',
  ]
  if host_is_prospero
    gum_sources += [
      'backend-prospero' / 'gummemory-prospero.c',
      'backend-prospero' / 'gumprocess-prospero.c',
      'backend-prospero' / 'gummoduleregistry-prospero.c',
      'backend-prospero' / 'gummodule-prospero.c',
      'gumstalkercache.c',
      'backend-posix' / 'gumstalkercache-posix.c',
      'backend-prospero' / 'gumstalkercache-prospero.c',
    ]
  else
    gum_sources += [
      'gumstalkercache.c',
      'backend-elf' / 'gumstalkercache-elf.c',
      'backend-posix' / 'gumstalkercache-posix.c',
      'backend-freebsd' / 'gummoduleregistry-freebsd.c',
    ]
  endif
endif

if host_os_family == 'qnx'
  gum_backend_headers += [
    'backend-qnx' / 'include' / 'gum' / 'gumqnx.h',
  ]
  gum_sources += [
    'backend-qnx' / 'gumprocess-qnx.c',
    'backend-qnx' / 'gumthreadregistry-qnx.c',
    'backend-qnx' / 'gummoduleregistry-qnx.c',
    'backend-qnx' / 'gummodule-qnx.c',
    'backend-qnx' / 'gummemory-qnx.c',
    'backend-posix' / 'gummemory-posix.c',
    'backend-posix' / 'gumtls-posix.c',
    'backend-posix' / 'gumexceptor-posix.c',
  ]
  if host_arch == 'arm'
    gum_sources += [
      'gumstalkercache.c',
      'backend-elf' / 'gumstalkercache-elf.c',
      'backend-posix' / 'gumstalkercache-posix.c',
    ]
  endif
endif

if host_os_family == 'none'
  gum_backend_headers += [
    'backend-barebone' / 'include' / 'gum' / 'gumbarebone.h',
  ]
  gum_sources += [
    'backend-barebone' / 'gumexceptor-barebone.c',
    'backend-barebone' / 'gummemory-barebone.c',
    'backend-barebone' / 'gummemoryaccessmonitor-barebone.c',
    'backend-barebone' / 'gumprocess-barebone.c',
    'backend-barebone' / 'gumthreadregistry-barebone.c',
    'backend-barebone' / 'gummoduleregistry-barebone.c',
    'backend-barebone' / 'gummodule-barebone.c',
    'backend-barebone' / 'gumtls-barebone.c',
    'backend-barebone' / 'gumsymbolutil-barebone.c',
    'gumstalkercache.c',
    'backend-barebone' / 'gumstalkercache-barebone.c',
    'backend-barebone' / 'gumbarebonestream.c',
  ]
endif

if host_executable_format == 'elf'
  gum_sources += [
    'backend-elf' / 'gumelfmapper.c',
    'backend-elf' / 'gummodule-elf.c',
  ]
  if host_os_family != 'qnx'
    gum_sources += 'backend-elf' / 'gummoduleregistry-elf.c'
  endif
endif

gum_x86_headers = [
  'arch-x86' / 'gumx86writer.h',
  'arch-x86' / 'gumx86relocator.h',
  'arch-x86' / 'gumx86reader.h',
]
if host_arch in ['x86', 'x86_64']
  gum_x86_headers += [
    'arch-x86' / 'gumx86backtracer.h',
  ]
  gum_sources += [
    'arch-x86' / 'gumx86backtracer.c',
    'backend-x86' / 'gumcpucontext-x86.c',
    'backend-x86' / 'gumprocess-x86.c',
    'backend-x86' / 'guminterceptor-x86.c',
    'backend-x86' / 'gumstalker-x86.c',
    'gumexecctxslot.c',
    'gumcodestore.c',
    'gumexecblock.c',
    'gumcachedblock.c',
    'gumblockrecorder.c',
    'gumcacheimage.c',
    'gumstoreimage.c',
    'gumcacheimagebuilder.c',
  ]
  if cc.get_argument_syntax() != 'msvc'
    gum_sources += 'backend-x86' / 'gumstalker-x86-glue.S'
  endif
endif

gum_arm_headers = [
  'arch-arm' / 'gumarmwriter.h',
  'arch-arm' / 'gumarmrelocator.h',
  'arch-arm' / 'gumthumbwriter.h',
  'arch-arm' / 'gumthumbrelocator.h',
  'arch-arm' / 'gumarmreg.h',
]
if host_arch == 'arm'
  gum_arm_headers += [
    'arch-arm' / 'gumarmbacktracer.h',
    'arch-arm' / 'gumarmreader.h',
    'arch-arm' / 'gumthumbreader.h',
  ]
  gum_sources += [
    'arch-arm' / 'gumarmbacktracer.c',
    'arch-arm' / 'gumarmreader.c',
    'arch-arm' / 'gumthumbreader.c',
    'backend-arm' / 'gumcpucontext-arm.c',
    'backend-arm' / 'gumprocess-arm.c',
    'backend-arm' / 'guminterceptor-arm.c',
    'backend-arm' / 'gumstalker-arm.c',
    'backend-arm' / 'gumstalker-arm-glue.S',
    'gumexecctxslot.c',
    'gumcodestore.c',
    'gumexecblock.c',
    'gumcachedblock.c',
    'gumblockrecorder.c',
    'gumcacheimage.c',
    'gumstoreimage.c',
    'gumcacheimagebuilder.c',
  ]
endif

gum_arm64_headers = [
  'arch-arm64' / 'gumarm64writer.h',
  'arch-arm64' / 'gumarm64relocator.h',
]
if host_arch == 'arm64'
  gum_arm64_headers += [
    'arch-arm64' / 'gumarm64backtracer.h',
    'arch-arm64' / 'gumarm64reader.h',
  ]
  gum_sources += [
    'arch-arm64' / 'gumarm64backtracer.c',
    'arch-arm64' / 'gumarm64reader.c',
    'backend-arm64' / 'gumcpucontext-arm64.c',
    'backend-arm64' / 'gumprocess-arm64.c',
    'backend-arm64' / 'guminterceptor-arm64.c',
    'backend-arm64' / 'gumstalker-arm64.c',
    'gumexecctxslot.c',
    'gumcodestore.c',
    'gumexecblock.c',
    'gumcachedblock.c',
    'gumblockrecorder.c',
    'gumcacheimage.c',
    'gumstoreimage.c',
    'gumcacheimagebuilder.c',
  ]
  if cc.get_argument_syntax() == 'msvc'
    gum_sources += [
      'backend-arm64' / 'gumstalker-arm64-glue.masm',
    ]
  else
    gum_sources += [
      'backend-arm64' / 'guminterceptor-arm64-glue.S',
      'backend-arm64' / 'gumstalker-arm64-glue.S',
    ]
    if cc.get_define('__ARM_FP') != ''
      gum_sources += [
        'backend-arm64' / 'memcpy-advsimd.S',
      ]
    endif
  endif
endif

gum_mips_headers = [
  'arch-mips' / 'gummipswriter.h',
  'arch-mips' / 'gummipsrelocator.h',
]
if host_arch in ['mips', 'mips64']
  gum_mips_headers += [
    'arch-mips' / 'gummipsbacktracer.h',
    'arch-mips' / 'gummipsreader.h',
  ]
  gum_sources += [
    'arch-mips' / 'gummipsbacktracer.c',
    'arch-mips' / 'gummipsreader.c',
    'backend-mips' / 'gumcpucontext-mips.c',
    'backend-mips' / 'gumprocess-mips.c',
    'backend-mips' / 'guminterceptor-mips.c',
    'backend-mips' / 'gumstalker-mips.c',
  ]
endif

if libunwind_dep.found()
  gum_backend_headers += [
    'backend-libunwind' / 'include' / 'gum' / 'gumunwbacktracer.h',
  ]
  gum_sources += [
    'backend-libunwind' / 'gumunwbacktracer.c',
  ]
endif

if libdwarf_dep.found()
  gum_sources += [
    'backend-libdwarf' / 'gumsymbolutil-libdwarf.c',
  ]
endif

gum_cmodule_runtime_sources = [
  'runtime' / 'cmodule-libc' / 'inttypes.h',
  'runtime' / 'cmodule-libc' / 'stdint.h',
  'runtime' / 'cmodule-libc' / 'stdio.h',
  'runtime' / 'cmodule-libc' / 'stdlib.h',
  'runtime' / 'cmodule-libc' / 'string.h',
  'runtime' / 'cmodule' / 'glib.h',
  'runtime' / 'cmodule' / 'gum' / 'gumdefs.h',
  'runtime' / 'cmodule' / 'gum' / 'gumprocess.h',
  'runtime' / 'cmodule' / 'gum' / 'gummodule.h',
  'runtime' / 'cmodule' / 'gum' / 'gummodulemap.h',
  'runtime' / 'cmodule' / 'gum' / 'gummemory.h',
  'runtime' / 'cmodule' / 'gum' / 'guminterceptor.h',
  'runtime' / 'cmodule' / 'gum' / 'gumstalker.h',
  'runtime' / 'cmodule' / 'gum' / 'gummetalarray.h',
  'runtime' / 'cmodule' / 'gum' / 'gummetalhash.h',
  'runtime' / 'cmodule' / 'gum' / 'gumspinlock.h',
  'runtime' / 'cmodule' / 'gum' / 'gumtls.h',
  'runtime' / 'cmodule' / 'json-glib' / 'json-glib.h',
]

if libcfabric_dep.found() or libtcc_dep.found()
  cmodule_libc_incdir = meson.current_source_dir() / 'runtime' / 'cmodule-libc'
else
  cmodule_libc_incdir = ''
endif

if libtcc_dep.found()
  if libtcc_dep.type_name() == 'internal'
    libtcc_incdir = meson.project_source_root() / 'subprojects' / 'tinycc' / 'include'
  else
    libtcc_incdir = libtcc_dep.get_variable('libdir') / 'tcc' / 'include'
  endif
else
  libtcc_incdir = ''
endif

gum_cmodule_runtime = custom_target('gum-cmodule-runtime',
  input: gum_cmodule_runtime_sources,
  output: ['gumcmodule-runtime.h'],
  command: [
    python,
    files('generate-cmodule-runtime.py'),
    meson.current_build_dir(),
    meson.current_source_dir(),
    meson.project_source_root() / 'gum',
    capstone_dep.get_variable('includedir') / 'capstone',
    cmodule_libc_incdir,
    libtcc_incdir,
    host_arch,
  ],
)

gum_sources += [gum_cmodule_runtime]

install_headers(gum_headers + gum_backend_headers, subdir: install_header_subdir)
install_headers(gum_x86_headers, subdir: install_header_subdir / 'arch-x86')
install_headers(gum_arm_headers, subdir: install_header_subdir / 'arch-arm')
install_headers(gum_arm64_headers, subdir: install_header_subdir / 'arch-arm64')
install_headers(gum_mips_headers, subdir: install_header_subdir / 'arch-mips')

gum_enums = gnome.mkenums('gum-enum-types',
  sources: gum_headers,
  c_template: 'gumenumtypes.c.template',
  h_template: 'gumenumtypes.h.template',
  install_dir: get_option('includedir') / install_header_subdir,
  install_header: true,
)
gum_enum_h = gum_enums[1]
gum_enums_dep = declare_dependency(sources: [gum_enum_h])

gum_public_deps = [glib_dep, gobject_dep, capstone_dep, gum_enums_dep]
gum_internal_deps = [glib_dep, gobject_dep, gio_dep, gio_os_package_dep, json_glib_dep,
  capstone_dep, threads_dep]
if libcfabric_dep.found()
  gum_internal_deps += libcfabric_dep
endif
if libtcc_dep.found()
  gum_internal_deps += libtcc_dep
endif
if ffi_dep.found()
  gum_internal_deps += ffi_dep
endif
if lzma_dep.found()
  gum_internal_deps += lzma_dep
endif

gum = library('frida-gum-' + api_version, gum_sources + gum_enums,
  c_args: frida_component_cflags,
  include_directories: gum_incdirs,
  link_args: extra_libs_private,
  dependencies: gum_internal_deps + extra_deps,
  install: true,
)

uninstalled_variables = {
  'frida_vapidir': meson.project_source_root() / 'vapi',
  'frida_dbghelp_prefix': uninstalled_dbghelp_prefix,
  'frida_symsrv_prefix': uninstalled_symsrv_prefix,
}

installed_variables = {
  'frida_vapidir': get_option('prefix') / get_option('datadir') / 'vala' / 'vapi',
  'frida_dbghelp_prefix': dbghelp_prefix,
  'frida_symsrv_prefix': symsrv_prefix,
}

gum_dep = declare_dependency(link_with: gum,
  include_directories: gum_incdirs,
  compile_args: extra_cflags,
  link_args: extra_libs_private,
  dependencies: gum_public_deps,
  variables: uninstalled_variables,
)

if gir_scanner.found()
  gum_introspect = executable('gum-introspect', 'gumintrospect.c',
    c_args: frida_component_cflags,
    dependencies: [gum_dep, gir_dep],
  )

  gir_args = [
    '--quiet',
    '-DGUM_GIR_COMPILATION',
    '--program=' + gum_introspect.full_path(),
  ]

  # The scanner runs gum-introspect through --program, and on Debian-derived
  # distros its deb-elf-get-needed wrapper opens that executable eagerly. Only
  # the object files, not the linked executable, would otherwise be on the
  # gir's dependency graph, letting the link race the scan. Feed an empty
  # generated header gated on the executable into the gir sources so the
  # executable is always linked before the scan runs.
  gum_introspect_built = custom_target('gum-introspect-built',
    input: gum_introspect,
    output: 'gum-introspect-built.h',
    command: [python, '-c', 'import sys; open(sys.argv[1], "w").close()',
      '@OUTPUT@'],
  )

  gnome.generate_gir(gum,
    sources: [gum_sources, gum_headers, gum_enum_h, gum_introspect_built],
    namespace: 'Gum',
    nsversion: api_version,
    identifier_prefix: 'Gum',
    symbol_prefix: 'gum',
    export_packages: 'gum',
    includes: ['GLib-2.0', 'GObject-2.0', 'Gio-2.0'],
    header: 'gum/gum.h',
    extra_args: gir_args + extra_gir_args_private,
    dependencies: declare_dependency(objects: gum_introspect.extract_objects()),
    install: true,
  )
endif

pkg = import('pkgconfig')
pkg.generate(gum,
  filebase: 'frida-gum-' + api_version,
  name: 'Gum',
  version: frida_version,
  description: 'Low-level code instrumentation library',
  requires: ['glib-2.0', 'gobject-2.0', 'gio-2.0', 'capstone'],
  requires_private: [gio_os_package_name, 'json-glib-1.0'] + extra_requires_private,
  subdirs: install_header_basedir,
  extra_cflags: extra_cflags,
  libraries_private: extra_libs_private,
  variables: installed_variables,
  uninstalled_variables: uninstalled_variables,
)

meson.override_dependency('frida-gum-' + api_version, gum_dep)

if 'gum' in get_option('devkits')
  subdir('devkit')
endif
