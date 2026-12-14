{
  # 'force_load' means to include the static libs into the shared lib or
  # executable. Therefore, it is enabled when building:
  # 1. The executable and it uses static lib (cctest and node)
  # 2. The shared lib
  # Linker optimizes out functions that are not used. When force_load=true,
  # --whole-archive,force_load and /WHOLEARCHIVE are used to include
  # all obj files in static libs into the executable or shared lib.
  'variables': {
    'variables': {
      'variables': {
        'force_load%': 'true',
        'current_type%': '<(_type)',
      },
      'force_load%': '<(force_load)',
      'conditions': [
        ['current_type=="static_library"', {
          'force_load': 'false',
        }],
        [ 'current_type=="executable" and node_target_type=="shared_library"', {
          'force_load': 'false',
        }]
      ],
    },
    'force_load%': '<(force_load)',
  },

  'conditions': [
    [ 'clang==1', {
      'cflags': [
        '-Werror=undefined-inline',
        #'-Werror=extra-semi',
        '-Werror=ctad-maybe-unsupported',
      ],
    }],
    [ '"<(_type)"=="executable"', {
      'msvs_settings': {
        'VCManifestTool': {
          'EmbedManifest': 'true',
          'AdditionalManifestFiles': 'src/res/node.exe.extra.manifest'
        }
      },
    }],
    [ 'node_shared=="true"', {
      'defines': [
        'NODE_SHARED_MODE',
      ],
      'conditions': [
        ['"<(_type)"=="executable"', {
          'defines': [
            'USING_UV_SHARED',
            'USING_V8_SHARED',
            'USING_V8_PLATFORM_SHARED',
            'BUILDING_NODE_EXTENSION'
          ],
          'defines!': [
            'BUILDING_V8_PLATFORM_SHARED=1',
            'BUILDING_V8_SHARED=1',
            'BUILDING_UV_SHARED=1'
          ]
        }],
      ],
    }],
    [ 'OS=="win"', {
      'defines!': [
        'NODE_PLATFORM="win"',
      ],
      'defines': [
        'FD_SETSIZE=1024',
        # we need to use node's preferred "win32" rather than gyp's preferred "win"
        'NODE_PLATFORM="win32"',
        '_UNICODE=1',
      ],
      'conditions': [
          [ 'clang != 1 or use_ccache_win != 1', {
            #'msvs_precompiled_header': 'tools/msvs/pch/node_pch.h',
            #'msvs_precompiled_source': 'tools/msvs/pch/node_pch.cc',
            'sources': [
            #  '<(_msvs_precompiled_header)',
            #  '<(_msvs_precompiled_source)',
            ],
          }]
      ]
    }, { # POSIX
      'defines': [ '__POSIX__' ],
    }],
    [ 'OS=="aix" or OS=="os400"', {
      'cflags': [ '-mcpu=power9' ],
    }],
    [ 'OS=="linux" and target_arch=="ppc64"', {
      'cflags': [ '-mcpu=power9' ],
    }],
    [ 'OS=="linux" and target_arch=="s390x"', {
      'cflags': [ '-march=z14' ],
    }],
    [ 'node_enable_d8=="true"', {
      #'dependencies': [ 'tools/v8_gypfiles/d8.gyp:d8' ],
    }],
    [ 'node_enable_v8windbg=="true"', {
      'dependencies': [ 'tools/v8_gypfiles/v8windbg.gyp:build_v8windbg' ],
    }],
    [ 'node_enable_v8debughelper=="true"', {
      'dependencies': [ 'tools/v8_gypfiles/v8_debug_helper.gyp:build_v8_debug_helper' ],
    }],
    [ 'node_use_bundled_v8=="true"', {
      'dependencies': [
        #'tools/v8_gypfiles/v8.gyp:v8_snapshot',
        #'tools/v8_gypfiles/v8.gyp:v8_libplatform',
      ],
    }],
    [ 'node_use_v8_platform=="true"', {
      'defines': [
        'NODE_USE_V8_PLATFORM=1',
      ],
    }, {
      'defines': [
        'NODE_USE_V8_PLATFORM=0',
      ],
    }],
    [ 'node_tag!=""', {
      'defines': [ 'NODE_TAG="<(node_tag)"' ],
    }],
    [ 'node_v8_options!=""', {
      'defines': [ 'NODE_V8_OPTIONS="<(node_v8_options)"'],
    }],
    [ 'node_release_urlbase!=""', {
      'defines': [
        'NODE_RELEASE_URLBASE="<(node_release_urlbase)"',
      ]
    }],
    # nwjs: _type guard -- these defines describe a *consumer* of node.dll, and
    # are meant for the executable that links it. Since upstream's node_base
    # split (26.7) the shared library itself depends on a static_library that
    # also includes node.gypi, so without this guard node_base exports
    # USING_UV_SHARED=1 into the `node` target, which already has
    # BUILDING_UV_SHARED=1 from common.gypi -- and uv.h refuses both at once
    # ("Define either BUILDING_UV_SHARED or USING_UV_SHARED, not both").
    # node_lib_target_name is a shared_library, so it still exports these to
    # the nodebin executable exactly as before.
    ['node_target_type=="shared_library" and _type!="static_library"', {
      'direct_dependent_settings': {
        'defines': [
          'USING_UV_SHARED=1',
          'BUILDING_NODE_EXTENSION=1',
        ],
      },
    }],
    [ 'v8_enable_i18n_support==1', {
      'defines': [ 'NODE_HAVE_I18N_SUPPORT=1' ],
      'dependencies': [
        '../icu/icu.gyp:icui18n',
        '../icu/icu.gyp:icuuc',
      ],
      'conditions': [
        [ 'icu_small=="true"', {
          'defines': [ 'NODE_HAVE_SMALL_ICU=1' ],
          'conditions': [
            [ 'icu_default_data!=""', {
              'defines': [
                'NODE_ICU_DEFAULT_DATA_DIR="<(icu_default_data)"',
              ],
            }],
          ],
      }]],
    }],
    [ 'node_use_bundled_v8=="true" and \
       node_enable_v8_vtunejit=="true" and (target_arch=="x64" or \
       target_arch=="ia32" or target_arch=="x32")', {
      'defines': [ 'NODE_ENABLE_VTUNE_PROFILING' ],
      'dependencies': [
        #'tools/v8_gypfiles/v8vtune.gyp:v8_vtune'
      ],
    }],
    [ 'node_no_browser_globals=="true"', {
      'defines': [ 'NODE_NO_BROWSER_GLOBALS' ],
    } ],
    [ 'node_shared_zlib=="false"', {
      'dependencies': [ 'deps/zlib/zlib.gyp:zlib' ],
      'defines': [ 'NODE_BUNDLED_ZLIB' ],
      'conditions': [
        [ 'force_load=="true"', {
          'xcode_settings': {
            'OTHER_LDFLAGS': [
              '-Wl,-force_load,<(PRODUCT_DIR)/<(STATIC_LIB_PREFIX)zlib<(STATIC_LIB_SUFFIX)',
            ],
          },
          'msvs_settings': {
            'VCLinkerTool': {
              'AdditionalOptions': [
                '/WHOLEARCHIVE:obj\\third_party\\node-nw\\deps\\zlib\\zlib<(STATIC_LIB_SUFFIX)',
              ],
            },
          },
          'conditions': [
            ['OS!="aix" and OS!="os400" and OS!="ios" and node_shared=="false"', {
              'ldflags': [
                '-Wl,--whole-archive',
                '<(obj_dir)/deps/zlib/<(STATIC_LIB_PREFIX)zlib<(STATIC_LIB_SUFFIX)',
                '-Wl,--no-whole-archive',
              ],
            }],
          ],
        }],
      ],
    }],

    [ 'node_shared_http_parser=="false"', {
      'dependencies': [
        'deps/llhttp/llhttp.gyp:llhttp'
      ],
    } ],

    [ 'node_shared_cares=="false"', {
      'dependencies': [ 'deps/cares/cares.gyp:cares' ],
    }],

    [ 'node_shared_libuv=="false"', {
      'dependencies': [ 'deps/uv/uv.gyp:libuv' ],
      'conditions': [
        [ 'force_load=="true"', {
          'xcode_settings': {
            'OTHER_LDFLAGS': [
              '-Wl,-force_load,<(PRODUCT_DIR)/libuv<(STATIC_LIB_SUFFIX)',
            ],
          },
          'msvs_settings': {
            'VCLinkerTool': {
              'AdditionalOptions': [
                '/WHOLEARCHIVE:obj\\third_party\\node-nw\\deps\\uv\\libuv<(STATIC_LIB_SUFFIX)',
              ],
            },
          },
          'conditions': [
            ['OS!="aix" and OS!="os400" and OS!="ios" and node_shared=="false"', {
              'ldflags': [
                '-Wl,--whole-archive',
                '<(obj_dir)/deps/uv/<(STATIC_LIB_PREFIX)uv<(STATIC_LIB_SUFFIX)',
                '-Wl,--no-whole-archive',
              ],
            }],
          ],
        }],
      ],
    }],

    [ 'node_shared_uvwasi=="false"', {
      'dependencies': [ 'deps/uvwasi/uvwasi.gyp:uvwasi' ],
    }],

    [ 'node_shared_nghttp2=="false"', {
      'dependencies': [ 'deps/nghttp2/nghttp2.gyp:nghttp2' ],
    }],
    [ 'OS=="win" and component=="shared_library"', {
      'libraries': [ '<(PRODUCT_DIR)/../nw/v8.dll.lib' ]
    }],
    [ 'OS=="win"', {
      'libraries': [ '<(PRODUCT_DIR)/../nw/obj/third_party/abseil-cpp/absl.lib' ]
    }],

    [ 'node_shared_ada=="false"', {
        #'dependencies': [ 'deps/ada/ada.gyp:ada' ],
    }],

    [ 'node_shared_merve=="false"', {
        'dependencies': [ 'deps/merve/merve.gyp:merve' ],
    }],

    [ 'node_shared_simdjson=="false"', {
        'dependencies': [ 'deps/simdjson/simdjson.gyp:simdjson' ],
    }],

    [ 'node_shared_simdutf=="false" and node_use_bundled_v8!="false"', {
        'dependencies': [ 'tools/v8_gypfiles/simdutf.gyp:simdutf' ],
    }],

    [ 'node_shared_brotli=="false"', {
      'dependencies': [ 'deps/brotli/brotli.gyp:brotli' ],
    }],

    [ 'node_use_sqlite=="true" and node_shared_sqlite=="false"', {
      'dependencies': [ 'deps/sqlite/sqlite.gyp:sqlite' ],
    }],

    [ 'node_use_ffi=="true" and node_shared_ffi=="false"', {
      'dependencies': [ 'deps/libffi/libffi.gyp:libffi' ],
    }],

    [ 'node_shared_zstd=="false"', {
      'dependencies': [ 'deps/zstd/zstd.gyp:zstd' ],
      'defines': [ 'NODE_BUNDLED_ZSTD' ],
    }],

    [ 'OS=="mac"', {
      # linking Corefoundation is needed since certain macOS debugging tools
      # like Instruments require it for some features. Security is needed for
      # --use-system-ca.
      'libraries': [ '-framework CoreFoundation -framework Security' ],
      'defines!': [
        'NODE_PLATFORM="mac"',
      ],
      'defines': [
        # we need to use node's preferred "darwin" rather than gyp's preferred "mac"
        'NODE_PLATFORM="darwin"',
      ],
    }],
    # nwjs: split out of the block above so it does not reach static_library
    # targets. gyp applies postbuilds to mac archives too, and there is no
    # ${EXECUTABLE_PATH} to install_name_tool there. See the _type note below.
    [ 'OS=="mac" and _type!="static_library"', {
     'postbuilds': [
       {
         'postbuild_name': 'Fix Framework Link',
         'action': [
           'install_name_tool',
           '-change',
           '@executable_path/../Frameworks/<(mac_product_name) Framework.framework/Versions/<(version_full)/<(mac_product_name) Framework',
           '@loader_path/<(mac_product_name) Framework',
           '${BUILT_PRODUCTS_DIR}/${EXECUTABLE_PATH}'
         ],
       },
     ],
    }],
    [ 'OS=="freebsd"', {
      'libraries': [
        '-lutil',
        '-lkvm',
      ],
    }],
    [ 'OS in "aix os400"', {
      'defines': [
        '_LINUX_SOURCE_COMPAT',
        '__STDC_FORMAT_MACROS',
      ],
      'conditions': [
        [ 'force_load=="true"', {
          'variables': {
            'exp_filename': '<(PRODUCT_DIR)/<(_target_name).exp',
          },
          'actions': [
            {
              'action_name': 'expfile',
              'inputs': [
                '<(obj_dir)',
              ],
              'outputs': [
                '<(exp_filename)',
              ],
              'action': [
                'sh', 'tools/create_expfile.sh',
                '<@(_inputs)',
                '<@(_outputs)',
              ],
            }
          ],
          'ldflags': [
            '-Wl,-bE:<(exp_filename)',
            '-Wl,-brtl',
          ],
        }],
      ],
    }],
    [ 'OS=="solaris"', {
      'libraries': [
        '-lkstat',
        '-lumem',
      ],
      'defines!': [
        'NODE_PLATFORM="solaris"',
      ],
      'defines': [
        # we need to use node's preferred "sunos"
        # rather than gyp's preferred "solaris"
        'NODE_PLATFORM="sunos"',
      ],
    }],
    [ 'node_use_bundled_v8=="true" and (OS=="freebsd" or OS=="linux" or OS=="openharmony") '
        'and node_shared=="false" and force_load=="true"', {
      'ldflags': [
        '-Wl,-z,noexecstack',
        '-Wl,--whole-archive <(v8_base)',
        '-Wl,--no-whole-archive',
      ]
    }],
    [ 'OS=="linux"', {
      'cflags': [ "-Wno-unused-result" ],
    }],
    [ 'OS=="linux" and component == "shared_library"', {
          'ldflags': [ '-L<(PRODUCT_DIR)/../nw/lib/', '-lv8',
                      '-Wl,--whole-archive <(V8_LIBBASE)',
                      '<(V8_PLTFRM)',
                      '<(LIBABSL)',
                      '-Wl,--no-whole-archive' ]
    }],
    # nwjs: libnode.so carries V8's libplatform and perfetto itself. Nothing in
    # Chromium references v8::platform, so with the (upstream) removal of
    # --whole-archive from Chromium's solink tool neither libv8_libplatform.a nor
    # libperfettonode.a is force-loaded into libnw.so any more, and
    # v8::platform::NewDefaultJobHandle (used by src/node_platform.cc) plus the
    # perfetto symbols that v8_libplatform/tracing-controller.o needs are no
    # longer exported from there. Node is built against Chromium's perfetto
    # (deps/perfetto/perfetto.gyp points at //third_party/perfetto headers), so
    # this mirrors what the mac branch force_loads and what node.dll links as
    # <(PRODUCT_DIR)/../nw/obj/v8/v8_libplatform.lib and libperfettonode.lib.
    [ 'OS=="linux" and component != "shared_library"', {
          'ldflags': [ '-L<(PRODUCT_DIR)/../nw/lib/', '-lnw',
                      '-Wl,--whole-archive',
                      '<(V8_LIBBASE)',
                      '<(V8_PLTFRM)',
                      '<(LIBPERFETTO)',
                      '<(LIBCXX)',
                      '<(LIBABSL)',
                      '-Wl,--no-whole-archive'
                     ]
    }],
    [ 'debug_node=="true"', {
      'cflags!': [ '-O3' ],
      'cflags': [ '-g', '-O0' ],
      'defines': [ 'DEBUG' ],
      'xcode_settings': {
        'OTHER_CFLAGS': [
          '-g', '-O0'
        ],
      },
    }],
    # nwjs: _type guard -- node.gypi is included by every target in node.gyp,
    # and gyp feeds OTHER_LDFLAGS straight into libtool's flags for
    # static_library targets (xcode_emulation.GetLibtoolflags). Archives do not
    # link, so the framework/-lv8/-force_load flags are meaningless there, and
    # the ninja generator emits them without expanding $!PRODUCT_DIR, producing
    # "bad $-escape" at build time. Upstream's node_base split (26.7) added the
    # first static_library target here, which is when this started to bite.
    [ 'OS=="mac" and component == "shared_library" and _type!="static_library"', {
      'xcode_settings': {
        'OTHER_LDFLAGS': [
          '-L<(PRODUCT_DIR)/../nw/', '-lv8',
          '<(PRODUCT_DIR)/../nw/nwjs\\ Framework.framework/nwjs\\ Framework',
                  '-Wl,-force_load <(V8_LIBBASE)',
                  '-Wl,-force_load <(LIBABSL)',
                  '-Wl,-force_load <(LIBCXXABI)',
                  '-Wl,-force_load <(V8_PLTFRM)',
                  '-Wl,-force_load <(LIBPERFETTO)',
        ],
      },
      'postbuilds': [
        {
          'postbuild_name': 'Fix iculib Link',
          'action': [
            'install_name_tool',
            '-change',
            '/usr/local/lib/libicuuc.dylib',
            '@rpath/libicuuc.dylib',
            '${BUILT_PRODUCTS_DIR}/${EXECUTABLE_PATH}'
          ],
        },
        {
          'postbuild_name': 'Fix iculib Link2',
          'action': [
            'install_name_tool',
            '-change',
            '/usr/local/lib/libicui18n.dylib',
            '@rpath/libicui18n.dylib',
            '${BUILT_PRODUCTS_DIR}/${EXECUTABLE_PATH}'
          ],
        },
      ],
    }],
    # nwjs: see the _type note on the shared_library block above.
    [ 'OS=="mac" and component != "shared_library" and _type!="static_library"', {
     'xcode_settings': {
       'OTHER_LDFLAGS': [
         '<(PRODUCT_DIR)/../nw/nwjs\\ Framework.framework/nwjs\\ Framework',
                 '-Wl,-force_load <(V8_LIBBASE)',
                 '-Wl,-force_load <(LIBABSL)',
                 '-Wl,-force_load <(LIBCXX)',
                 '-Wl,-force_load <(V8_PLTFRM)',
                 '-Wl,-force_load <(LIBPERFETTO)',
       ],
     },
    }],
    [ 'coverage=="true" and node_shared=="false" and OS in "mac freebsd linux openharmony"', {
      'cflags!': [ '-O3' ],
      'ldflags': [ '--coverage',
                   '-g',
                   '-O0' ],
      'cflags': [ '--coverage',
                   '-g',
                   '-O0' ],
      'xcode_settings': {
        'OTHER_CFLAGS': [
          '--coverage',
          '-g',
          '-O0'
        ],
      },
      'conditions': [
        [ '_type=="executable"', {
          'xcode_settings': {
            'OTHER_LDFLAGS': [ '--coverage', ],
          },
        }],
      ],
    }],
    [ 'coverage=="true"', {
      'defines': [
        'ALLOW_ATTACHING_DEBUGGER_IN_WATCH_MODE',
        'ALLOW_ATTACHING_DEBUGGER_IN_TEST_RUNNER',
      ],
    }],
    [ 'OS=="sunos"', {
      'ldflags': [ '-Wl,-M,/usr/lib/ld/map.noexstk' ],
    }],
    [ 'OS=="linux" or OS=="openharmony"', {
      'libraries!': [
        '-lrt'
      ],
    }],
    [ 'OS in "freebsd linux openharmony"', {
      'ldflags': [ '-Wl,-z,relro',
                   '-Wl,-z,now',
                   '-Wl,--gc-sections' ]
    }],
    [ 'node_use_openssl=="true"', {
      'defines': [ 'HAVE_OPENSSL=1' ],
      'conditions': [
        [ 'node_shared_openssl=="false"', {
          'defines': [ 'OPENSSL_API_COMPAT=0x10100000L', ],
          'dependencies': [
            './deps/openssl/openssl.gyp:openssl',

            # For tests
            #'./deps/openssl/openssl.gyp:openssl-cli',
          ],
          'conditions': [
            # -force_load or --whole-archive are not applicable for
            # the static library
            [ 'force_load=="true"', {
              'xcode_settings': {
                'OTHER_LDFLAGS': [
                  #'-Wl,-force_load,<(PRODUCT_DIR)/<(openssl_product)',
                ],
              },
              'msvs_settings': {
                'VCLinkerTool': {
                  'AdditionalOptions': [
                    '/WHOLEARCHIVE:obj\\third_party\\node-nw\\deps\\openssl\\openssl<(STATIC_LIB_SUFFIX)',
                  ],
                },
              },
              'conditions': [
                ['OS in "linux freebsd openharmony" and node_shared=="false"', {
                  'ldflags': [
                    #'-Wl,--whole-archive,'
                    #  '<(obj_dir)/deps/openssl/<(openssl_product)',
                    #'-Wl,--no-whole-archive',
                  ],
                }],
                # openssl.def is based on zlib.def, zlib symbols
                # are always exported.
                ['use_openssl_def==1', {
                  'sources': ['<(SHARED_INTERMEDIATE_DIR)/openssl.def'],
                }],
                ['OS=="win" and use_openssl_def==0', {
                  'sources': ['deps/zlib/win32/zlib.def'],
                }],
              ],
            }],
          ]
        }],
      ]
    }, {
      'defines': [ 'HAVE_OPENSSL=0' ]
    }],
    [ 'node_use_amaro=="true"', {
      'defines': [ 'HAVE_AMARO=1' ],
    }, {
      'defines': [ 'HAVE_AMARO=0' ]
    }],
    [ 'node_use_sqlite=="true"', {
      'defines': [ 'HAVE_SQLITE=1' ],
    }, {
      'defines': [ 'HAVE_SQLITE=0' ]
    }],
    [ 'node_use_ffi=="true"', {
      'defines': [ 'HAVE_FFI=1' ],
    }, {
      'defines': [ 'HAVE_FFI=0' ]
    }],
    [ 'node_shared_ffi=="true"', {
      'defines': [ 'NODE_SHARED_FFI=1' ],
    }, {
      'defines': [ 'NODE_SHARED_FFI=0' ]
    }],
    [ 'node_use_quic=="true"', {
      'conditions': [
        [ 'node_shared_openssl=="false"', {
          'dependencies': [
            './deps/ngtcp2/ngtcp2.gyp:ngtcp2',
            './deps/ngtcp2/ngtcp2.gyp:nghttp3',

            # For tests
            './deps/ngtcp2/ngtcp2.gyp:ngtcp2_test_server',
            './deps/ngtcp2/ngtcp2.gyp:ngtcp2_test_client',
          ],
        }],
      ],
    }],
  ],
}
