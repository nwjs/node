{
  'variables': {
    'perfetto_sdk_sources': [
      'sdk/perfetto.cc',
      'sdk/perfetto.h',
    ]
  },
  'targets': [
    {
      'target_name': 'perfetto_sdk',
      'type': 'static_library',
      'toolsets': ['host', 'target'],
      'include_dirs': [ 'sdk' ],
      'direct_dependent_settings': {
        # Use like `#include "perfetto.h"`
        'include_dirs': [ 'sdk' ],
      },
      'sources': [
        '<@(perfetto_sdk_sources)',
      ],
      'conditions': [
        # nwjs: the amalgamation includes <windows.h> (sdk/perfetto.cc:73773)
        # and then <winsock2.h> two lines later. Without WIN32_LEAN_AND_MEAN
        # the first pulls in the Winsock 1.1 <winsock.h>, and winsock2.h then
        # redefines protoent/WSAData. Chromium builds this same source with
        # WIN32_LEAN_AND_MEAN (build/config/win/BUILD.gn); upstream node never
        # hits it because v8_use_perfetto defaults to 0 there, so nothing but
        # nw compiles the bundled SDK.
        ['OS=="win"', {
          'defines': [ 'WIN32_LEAN_AND_MEAN' ],
        }],
        # nwjs: when node is built as part of nw, compile against Chromium's
        # perfetto instead of the bundled SDK amalgamation. Chromium's copy is
        # built by //third_party/perfetto:libperfettonode as <(LIBPERFETTO) and
        # is the one libnw.so/libv8_libplatform were compiled against; it also
        # already provides perfetto::base::*, the client API and the trace
        # processor, so linking the amalgamation as well duplicates them.
        # The library itself is added to the link by node.gypi, next to
        # <(V8_PLTFRM).
        ['building_nw==1', {
          'sources!': [ '<@(perfetto_sdk_sources)' ],
          'direct_dependent_settings': {
            # Mirrors the include set Chromium uses for perfetto objects.
            'include_dirs': [
              '<(PRODUCT_DIR)/../../third_party/perfetto',
              '<(PRODUCT_DIR)/../../third_party/perfetto/include',
              '<(PRODUCT_DIR)/../nw/gen/third_party/perfetto',
              '<(PRODUCT_DIR)/../nw/gen/third_party/perfetto/build_config',
            ],
          },
        }],
      ],
    },
  ]
}
