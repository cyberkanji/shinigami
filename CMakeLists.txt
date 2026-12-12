cmake_minimum_required(VERSION 3.20)
project(shinigami LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(shinigami
  src/main.cpp
  src/pe.cpp
  src/input.cpp
  src/harness.cpp
  src/fuzz.cpp
  src/corpus.cpp
  src/triage.cpp
  src/ui.cpp
)

target_compile_definitions(shinigami PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
target_include_directories(shinigami PRIVATE src)

if (MSVC)
  target_compile_options(shinigami PRIVATE /W4 /permissive- /EHsc /utf-8)
endif()

# Unicorn is the only dependency. Point UNICORN_ROOT at a source tree that has
# already been built (`cmake --build <tree>/build --target unicorn`), or let
# CMake fetch and build it.
set(UNICORN_ROOT "" CACHE PATH "unicorn source tree containing include/ and a built library")

if (UNICORN_ROOT)
  target_include_directories(shinigami PRIVATE "${UNICORN_ROOT}/include")
  find_library(UNICORN_LIBRARY
    NAMES unicorn_static unicorn
    PATHS "${UNICORN_ROOT}/build" "${UNICORN_ROOT}/build/Release" "${UNICORN_ROOT}/build/Debug"
    NO_DEFAULT_PATH)
  if (NOT UNICORN_LIBRARY)
    message(FATAL_ERROR "no unicorn library under ${UNICORN_ROOT}/build — build it first")
  endif()
  target_link_libraries(shinigami PRIVATE "${UNICORN_LIBRARY}")
  if (WIN32 AND UNICORN_LIBRARY MATCHES "unicorn\\.lib$")
    target_link_libraries(shinigami PRIVATE ws2_32 bcrypt)
  endif()
else()
  include(FetchContent)
  set(UNICORN_ARCH x86 CACHE STRING "" FORCE)
  set(UNICORN_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  set(UNICORN_INSTALL OFF CACHE BOOL "" FORCE)
  FetchContent_Declare(unicorn
    GIT_REPOSITORY https://github.com/unicorn-engine/unicorn.git
    GIT_TAG 2.1.2
    GIT_SHALLOW TRUE)
  FetchContent_MakeAvailable(unicorn)
  target_include_directories(shinigami PRIVATE "${unicorn_SOURCE_DIR}/include")
  target_link_libraries(shinigami PRIVATE unicorn)
  if (WIN32)
    target_link_libraries(shinigami PRIVATE ws2_32 bcrypt)
  endif()
endif()
