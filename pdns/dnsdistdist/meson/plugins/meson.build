all_plugins = get_option('plugins')

if all_plugins.length() > 0
  # this needs to be done early in the meson process, so cannot be moved to
  # the pdns/dnsdistdist/plugins/ directory
  if target_machine.system() != 'darwin'
    add_project_link_arguments('-Wl,--export-dynamic', language: ['c', 'cpp'])
  else
    add_project_link_arguments('-rdynamic', language: ['c', 'cpp'])
  endif
endif
