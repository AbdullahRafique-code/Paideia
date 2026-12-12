cmake_minimum_required(VERSION 3.20)
project(PaideiaFSM LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(MSVC)
    add_compile_options(/W4)
else()
    add_compile_options(-Wall -Wextra)
endif()

include_directories(include)
include_directories(external)

add_executable(fsm_engine src/main.cpp src/FSMEngine.cpp src/CveMatcher.cpp)
