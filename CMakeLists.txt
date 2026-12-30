cmake_minimum_required(VERSION 3.24)
project(NetMonitor VERSION 1.1.5 LANGUAGES C CXX RC)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
find_package(Qt6 6.5 REQUIRED COMPONENTS Core Gui Widgets Network Sql Test)
add_compile_options(/W4 /utf-8 /permissive- /wd4458)
add_compile_definitions(NM_VERSION="${PROJECT_VERSION}" UNICODE _UNICODE WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)

# Zstandard 1.5.7, unverändert aus dem offiziellen Paket (SHA-256 eb33e51f49a15e023950cd7825ca74a4a2b43db8354825ac24fc1b7ee09e6fa3), fest eingebunden
file(GLOB ZSTD_SRC CONFIGURE_DEPENDS third_party/zstd/lib/common/*.c third_party/zstd/lib/compress/*.c third_party/zstd/lib/decompress/*.c)
add_library(zstd STATIC ${ZSTD_SRC})
target_include_directories(zstd PUBLIC third_party/zstd/lib)
target_compile_options(zstd PRIVATE /w)
target_compile_definitions(zstd PRIVATE ZSTD_DISABLE_ASM)
set_target_properties(zstd PROPERTIES AUTOMOC OFF AUTORCC OFF)

add_library(core STATIC src/store.cpp src/store.h src/migrate.cpp src/migrate.h src/adblock.cpp src/adblock.h src/dnslink.cpp src/dnslink.h src/dnsdemo.cpp src/packet.cpp src/geo.cpp src/flows.cpp src/config.cpp src/twin.cpp src/twin.h src/winsys.cpp src/capture.cpp src/capture.h src/firewall.cpp src/router.cpp src/router.h src/engine.cpp src/engine.h src/netcfg.cpp src/netcfg.h src/line.cpp src/line.h src/history.cpp src/history.h src/diag.cpp src/diag.h src/connectionpath.cpp src/connectionpath.h src/shaper.cpp src/shaper.h src/divert.cpp src/divert.h src/redirect.cpp src/redirect.h src/modes.cpp src/modes.h src/home.cpp src/home.h src/boxlink.cpp src/boxlink.h src/quota.cpp src/quota.h src/updater.cpp src/updater.h src/geofence.cpp src/geofence.h src/threatfeed.cpp src/threatfeed.h src/threatguard.cpp src/threatguard.h src/identify.cpp src/identify.h src/burst.cpp src/burst.h src/shortevents.cpp src/shortevents.h src/wfp.h src/rulestore.cpp src/rulestore.h src/lang.cpp src/lang.h src/stability.cpp src/stability.h src/stabilitymetrics.cpp src/stabilitymetrics.h src/dnstest.cpp src/dnstest.h)
target_include_directories(core PUBLIC src)
target_link_libraries(core PRIVATE zstd)
target_link_libraries(core PUBLIC Qt6::Core Qt6::Network Qt6::Sql ws2_32 iphlpapi fwpuclnt dnsapi wininet crypt32 version advapi32 rpcrt4 wlanapi rasapi32 winmm bcrypt shell32 user32 wintrust)

if(EXISTS ${CMAKE_SOURCE_DIR}/src/main.cpp)
  add_library(ui STATIC src/dnspage.cpp src/dnspage.h src/dnstabs.cpp src/dnsviews.cpp src/dnsviews.h src/dnsui.h src/keep.h src/askdialog.cpp src/askdialog.h src/mainwindow.cpp src/mainwindow.h src/netview.cpp src/netview.h src/pathview.cpp src/pathview.h src/widget.cpp src/widget.h src/adapterview.cpp src/adapterview.h src/adapterpage.cpp src/adapterpage.h src/linepage.cpp src/linepage.h src/diagpage.cpp src/diagpage.h src/homepage.cpp src/homepage.h src/boxpage.cpp src/boxpage.h src/boxview.cpp src/boxview.h src/meshview.cpp src/meshview.h src/statspage.cpp src/statspage.h src/brand.cpp src/brand.h src/fwpages.cpp src/fwpages.h src/threatpage.cpp src/threatpage.h src/diagtools.cpp src/diagtools.h src/shapepage.cpp src/shapepage.h src/stabilitypage.cpp src/stabilitypage.h src/dnstestpage.cpp src/dnstestpage.h src/models.cpp src/models.h)
  target_link_libraries(ui PUBLIC core Qt6::Gui Qt6::Widgets dwmapi shell32)
  set(APP src/main.cpp res/app.qrc res/app.rc)
  add_executable(NetMonitor WIN32 ${APP})
  target_link_libraries(NetMonitor PRIVATE ui)
  target_link_options(NetMonitor PRIVATE "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'")
  # Gleiche App ohne Admin-Abfrage, nur zum Entwickeln und für Bildschirmfotos
  add_executable(NetMonitorDev WIN32 EXCLUDE_FROM_ALL ${APP})
  target_compile_definitions(NetMonitorDev PRIVATE NM_DEV)
  target_link_libraries(NetMonitorDev PRIVATE ui)
endif()

enable_testing()
add_executable(tests tests/tests.cpp src/brand.cpp res/app.qrc)
target_link_libraries(tests PRIVATE core Qt6::Gui Qt6::Test)
add_test(NAME tests COMMAND tests)

# Oberflächentests: echtes Hauptfenster mit Beispieldaten, ohne sichtbare Fenster
add_executable(uitests EXCLUDE_FROM_ALL tests/uitests.cpp res/app.qrc)
target_link_libraries(uitests PRIVATE ui Qt6::Test)
