cmake_minimum_required(VERSION 3.15)
project(wannasmile CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

add_executable(wannasmile
    src/main.cpp
    src/aes.cpp
    src/bigint.cpp
    src/recover.cpp
    res/resource.rc
)

if(WIN32)
    target_link_libraries(wannasmile PRIVATE psapi advapi32 user32)
    if(MINGW)
        target_link_options(wannasmile PRIVATE -municode -static -static-libgcc -static-libstdc++)
    endif()
    if(MSVC)
        target_compile_options(wannasmile PRIVATE /W3 /utf-8)
        target_link_options(wannasmile PRIVATE /SUBSYSTEM:CONSOLE)
        set_target_properties(wannasmile PROPERTIES LINK_FLAGS "/ENTRY:wmainCRTStartup")
    endif()
endif()

add_executable(selftest_core
    tools/selftest_core.cpp
    src/aes.cpp
    src/bigint.cpp
    src/recover.cpp
)

enable_testing()
add_test(NAME core COMMAND selftest_core)
