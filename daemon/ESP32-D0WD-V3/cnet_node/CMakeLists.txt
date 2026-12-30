cmake_minimum_required(VERSION 3.16)

set(EXTRA_COMPONENT_DIRS
    "${CMAKE_CURRENT_LIST_DIR}/../cnet-core"
    "${CMAKE_CURRENT_LIST_DIR}/../../../plugins/ESP32-D0WD-V3/com"
    "${CMAKE_CURRENT_LIST_DIR}/../../../plugins/ESP32-D0WD-V3/app"
    "${CMAKE_CURRENT_LIST_DIR}/../../../third_party/espressif__mdns"
)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(cnet_node)
