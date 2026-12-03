cmake_minimum_required(VERSION 3.16)
project(instant_pqc VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(instant_pqc INTERFACE)
target_include_directories(instant_pqc INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)

enable_testing()
add_executable(test_instant_pqc tests/test_instant_pqc.cpp)
target_link_libraries(test_instant_pqc PRIVATE instant_pqc)
add_test(NAME InstantPqcCppTest COMMAND test_instant_pqc)
