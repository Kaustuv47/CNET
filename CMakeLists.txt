cmake_minimum_required(VERSION 3.20)
project(CNET_Monorepo C)
if(APPLE)
    enable_language(OBJC)
endif()

include(CTest)

add_subdirectory(daemon)
