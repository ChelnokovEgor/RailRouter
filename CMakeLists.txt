cmake_minimum_required(VERSION 3.16)
project(rail_cargo_router LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_compile_options(-Wall -Wextra -O2 -fstack-protector-strong)
add_compile_definitions(_FORTIFY_SOURCE=2)
add_link_options(-pie)

find_package(OpenSSL REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(PQXX REQUIRED libpqxx)

add_executable(rcr
    src/main.cpp
    src/security.cpp
    src/database.cpp
    src/route_finder.cpp
)

target_include_directories(rcr PRIVATE include ${PQXX_INCLUDE_DIRS})
target_link_libraries(rcr PRIVATE OpenSSL::Crypto ${PQXX_LIBRARIES})
target_link_directories(rcr PRIVATE ${PQXX_LIBRARY_DIRS})

find_package(Threads REQUIRED)
add_executable(rcr_web
    src/web_main.cpp
    src/security.cpp
    src/database.cpp
    src/route_finder.cpp
)
target_include_directories(rcr_web PRIVATE include ${PQXX_INCLUDE_DIRS})
target_link_libraries(rcr_web PRIVATE OpenSSL::Crypto ${PQXX_LIBRARIES} Threads::Threads)
target_link_directories(rcr_web PRIVATE ${PQXX_LIBRARY_DIRS})

add_executable(rcr_tests
    tests/test_route_finder.cpp
    src/route_finder.cpp
)
target_include_directories(rcr_tests PRIVATE include)
