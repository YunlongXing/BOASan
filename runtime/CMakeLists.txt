cmake_minimum_required(VERSION 3.16)
project(boasan_rt C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(Threads REQUIRED)

add_library(boasan_rt SHARED boasan_rt.c)
target_include_directories(boasan_rt PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(boasan_rt PUBLIC Threads::Threads ${CMAKE_DL_LIBS})

add_library(boasan_rt_static STATIC boasan_rt.c)
target_include_directories(boasan_rt_static PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(boasan_rt_static PUBLIC Threads::Threads ${CMAKE_DL_LIBS})
set_target_properties(boasan_rt_static PROPERTIES OUTPUT_NAME boasan_rt)
