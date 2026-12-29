opt_xsk = get_option('xsk')
set_variable('have_xsk', false)
dep_libbpf = dependency('', required: false)
dep_libxdp = dependency('', required: false)

if opt_xsk.allowed()
  clang_bpf_works = false
  # allow falling back to the C compiler, which might be a versioned clang (clang-19)
  clang_bpf = find_program('clang', meson.get_compiler('c').cmd_array()[-1], version: '>= 10.0.0', required: false)
  if clang_bpf.found()
    clang_bpf_works = run_command(clang_bpf, '-target', 'bpf', '--print-supported-cpus', check: false).returncode() == 0
  endif

  if opt_xsk.enabled() and not clang_bpf_works
    error('XSK support requested but we have not been able to compile BPF programs with clang')
  endif

  if clang_bpf_works
    dep_libbpf = dependency('libbpf', required: opt_xsk.enabled())
    dep_libxdp = dependency('libxdp', required: opt_xsk.enabled())

    if dep_libbpf.found() and dep_libxdp.found()
      has = cxx.has_function('bpf_xdp_query', dependencies: dep_libbpf)
      conf.set('HAVE_BPF_XDP_QUERY', has, description: 'Have BPF bpf_xdp_query')
    endif

    conf.set('HAVE_LIBBPF', dep_libbpf.found(), description: 'BPF library')
    conf.set('HAVE_XSK', dep_libbpf.found() and dep_libxdp.found(), description: 'AF_XDP (XSK) support enabled')
  endif

  set_variable('have_xsk', dep_libbpf.found() and dep_libxdp.found())
  summary('AF_XDP (XSK)', dep_libbpf.found() and dep_libxdp.found(), bool_yn: true, section: 'XSK')
endif
