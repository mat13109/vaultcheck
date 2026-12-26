cmake_minimum_required(VERSION 3.21)
project(vaultcheck LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(Qt6 REQUIRED COMPONENTS Core Gui Network Qml Quick QuickControls2 DBus Test)

# Everything but main.cpp, shared by the app and the tests, so each source
# compiles once and a new file in src/ needs no line here.
file(GLOB vaultcheck_sources CONFIGURE_DEPENDS src/*.cpp src/*.h)
list(REMOVE_ITEM vaultcheck_sources ${CMAKE_SOURCE_DIR}/src/main.cpp)
add_library(vaultcheck_core STATIC ${vaultcheck_sources})
target_include_directories(vaultcheck_core PUBLIC src)
target_link_libraries(vaultcheck_core PUBLIC
  Qt6::Core Qt6::Gui Qt6::Network Qt6::Qml Qt6::Quick Qt6::QuickControls2 Qt6::DBus)
target_compile_options(vaultcheck_core PUBLIC -Wall -Wextra)

add_executable(vaultcheck src/main.cpp src/resources.qrc)
target_link_libraries(vaultcheck PRIVATE vaultcheck_core)

# The tests load the real Main.qml, so they carry the resources too.
enable_testing()
add_executable(vaultcheck_tests tests/vaultcheck_tests.cpp src/resources.qrc)
target_link_libraries(vaultcheck_tests PRIVATE vaultcheck_core Qt6::Test)
add_test(NAME vaultcheck_tests COMMAND vaultcheck_tests)
set_tests_properties(vaultcheck_tests PROPERTIES ENVIRONMENT QT_QPA_PLATFORM=offscreen)

# `cmake --install build --prefix ~/.local` puts the app in the launcher
# before it is packaged; a package installs the same files under /usr.
include(GNUInstallDirs)
install(TARGETS vaultcheck RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES share/vaultcheck.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
install(FILES share/vaultcheck.svg DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps)
install(FILES LICENSE DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/vaultcheck)

configure_file(src/audit.py audit.py COPYONLY)
install(FILES src/audit.py requirements.lock DESTINATION ${CMAKE_INSTALL_DATADIR}/vaultcheck)
install(DIRECTORY ${CMAKE_BINARY_DIR}/lib/ DESTINATION ${CMAKE_INSTALL_DATADIR}/vaultcheck/lib
        PATTERN "bin" EXCLUDE PATTERN "__pycache__" EXCLUDE)
add_test(NAME scanner COMMAND /usr/bin/python3 -IBS ${CMAKE_SOURCE_DIR}/tests/test_audit.py ${CMAKE_BINARY_DIR}/audit.py)
add_test(NAME installed_flow COMMAND vaultcheck --self-test)
set_tests_properties(scanner installed_flow vaultcheck_tests PROPERTIES TIMEOUT 45)

add_executable(portal_test tests/portal_test.cpp)
target_link_libraries(portal_test PRIVATE Qt6::Core Qt6::DBus)
add_test(NAME portal_identity COMMAND dbus-run-session -- $<TARGET_FILE:portal_test> $<TARGET_FILE:vaultcheck>)
set_tests_properties(portal_identity PROPERTIES TIMEOUT 15)
