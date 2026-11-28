cmake_minimum_required(VERSION 3.22)

set(IDF_TARGET esp32s3)
set(SDKCONFIG "${CMAKE_BINARY_DIR}/sdkconfig" CACHE FILEPATH "Generated SDK configuration")
set(KF_X4C_APP_IMAGE "" CACHE FILEPATH "Exact Keyferry app binary to bind to this loader")

include("${CMAKE_CURRENT_LIST_DIR}/../deny_sdk_flash.cmake")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
keyferry_x4_guard_bootloader_subproject()
idf_build_set_property(MINIMAL_BUILD ON)
project(x4c_loader)
keyferry_x4_disable_sdk_flash()

if(NOT "${IDF_VERSION_MAJOR}.${IDF_VERSION_MINOR}.${IDF_VERSION_PATCH}" VERSION_EQUAL "5.5.5")
    message(FATAL_ERROR "The X4 Classic loader requires ESP-IDF v5.5.5")
endif()

set(image_size 0)
set(image_digest "0")
if(KF_X4C_APP_IMAGE)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${KF_X4C_APP_IMAGE}")
    file(SIZE "${KF_X4C_APP_IMAGE}" image_size)
    if(image_size LESS 1 OR image_size GREATER 2097152)
        message(FATAL_ERROR "The bound app image must fit in the 2 MiB Keyferry partition")
    endif()
    file(SHA256 "${KF_X4C_APP_IMAGE}" image_sha256)
    string(REGEX REPLACE "(..)" "0x\\1, " image_digest "${image_sha256}")
endif()
file(CONFIGURE OUTPUT "${CMAKE_BINARY_DIR}/kf_install.h" CONTENT [=[
#define KF_EXPECTED_IMAGE_SIZE @image_size@u
#define KF_EXPECTED_IMAGE_DIGEST { @image_digest@ }
]=] @ONLY)
