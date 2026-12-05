# SPDX-License-Identifier: LGPL-2.1-or-later
project('libfprint-2-tod-1-bcm5834', 'c',
  version: '0.1.0',
  default_options: ['warning_level=2', 'c_std=gnu11'])

tod_dep = dependency('libfprint-2-tod-1')
tod_dir = tod_dep.get_variable(pkgconfig: 'libdir', default_value: '/usr/lib/x86_64-linux-gnu') \
  / 'libfprint-2' / 'tod-1'

add_project_arguments('-Wno-unused-parameter', '-Wno-missing-field-initializers',
  language: 'c')

shared_module('fprint-2-tod-1-bcm5834', 'bcm5834.c',
  name_prefix: 'lib',
  dependencies: [tod_dep, dependency('gmodule-2.0')],
  gnu_symbol_visibility: 'hidden',
  install: true,
  install_dir: tod_dir)
