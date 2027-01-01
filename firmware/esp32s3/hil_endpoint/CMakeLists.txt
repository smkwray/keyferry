cmake_minimum_required(VERSION 3.16)

set(IDF_TARGET "esp32s3" CACHE STRING "ESP-IDF target")
set(PROJECT_VER "0.1.0")
set(SDKCONFIG "${CMAKE_BINARY_DIR}/sdkconfig")
set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/../components")
set(KEYFERRY_BOARD "" CACHE STRING "Compile-time keyferry board profile")
option(KEYFERRY_RESOURCE_ONLY "Non-installable resource build with zero authority" OFF)
option(KEYFERRY_X4_STORAGE_PROVISIONING "X4 offline provisioning candidate using private partitions" OFF)
option(KEYFERRY_GENERIC "One image for every unit; identity comes only from private partitions" OFF)
set(KEYFERRY_PRIVATE_HEADER "" CACHE FILEPATH
    "Optional pre-materialized private device header")
set(KEYFERRY_BLE_HID_SPIKE "off" CACHE STRING
    "Off-device BLE HID resource spike: off, security, or hid")
option(KEYFERRY_MSC_SIZE_PROBE
    "Unflashed, empty-medium MSC descriptor and resource measurement" OFF)
option(KEYFERRY_MSC_MEMORY_PROBE
    "Unflashed MSC internal-memory probe image and candidate layout" OFF)
set(KEYFERRY_POINTER_DEFAULT OFF)
if(KEYFERRY_BOARD STREQUAL "m5stack_atoms3_lite")
    set(KEYFERRY_POINTER_DEFAULT ON)
endif()
option(KEYFERRY_POINTER_EXTENDED "F1 pointer report-ID personality" ${KEYFERRY_POINTER_DEFAULT})
option(KEYFERRY_POINTER_ABSOLUTE_ONLY
    "Extended pointer with absolute report 4 only (macOS absolute drag; no relative motion)" OFF)
if(KEYFERRY_POINTER_ABSOLUTE_ONLY AND NOT KEYFERRY_POINTER_EXTENDED)
    message(FATAL_ERROR "The absolute-only pointer requires the extended pointer personality")
endif()
option(KEYFERRY_FILE_HANDOFF
    "Opt-in RAM-backed USB file handoff candidate" OFF)
if(KEYFERRY_FILE_HANDOFF AND KEYFERRY_MSC_SIZE_PROBE)
    message(FATAL_ERROR "File handoff and MSC probes are separate build modes")
endif()
if(KEYFERRY_MSC_MEMORY_PROBE AND NOT KEYFERRY_MSC_SIZE_PROBE)
    message(FATAL_ERROR "MSC memory probe requires the MSC size probe")
endif()
if(KEYFERRY_MSC_SIZE_PROBE)
    # Deliberately invalid as a release version so firmware-tool cannot plan
    # an app-only update from an exploratory image.
    set(PROJECT_VER "msc-size-probe")
endif()
if(KEYFERRY_MSC_MEMORY_PROBE)
    # The authenticated wire identity requires a valid SemVer. Firmware-tool
    # reserves this prerelease identifier so it cannot become an update image.
    set(PROJECT_VER "0.0.0-probe.mem")
endif()
if(KEYFERRY_FILE_HANDOFF)
    set(PROJECT_VER "0.2.0-file.4-diag")
endif()
if(KEYFERRY_POINTER_EXTENDED)
    set(PROJECT_VER "0.3.0-pointer.10")
    add_compile_definitions(KEYFERRY_POINTER_EXTENDED=1)
endif()
if(KEYFERRY_POINTER_ABSOLUTE_ONLY)
    add_compile_definitions(KEYFERRY_POINTER_ABSOLUTE_ONLY=1)
endif()
set_property(CACHE KEYFERRY_BLE_HID_SPIKE PROPERTY STRINGS off security hid)
set(KEYFERRY_WORKSPACE_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../..")
set(KEYFERRY_PRIVATE_CONFIG_DIR "${CMAKE_BINARY_DIR}/private-config")

include("${CMAKE_CURRENT_LIST_DIR}/../boards/load_board_profile.cmake")
if(KEYFERRY_X4_SDK_WRITE_DISABLED AND NOT KEYFERRY_BOARD STREQUAL "x4_classic")
    message(FATAL_ERROR "Use a separate build directory for other boards")
endif()
if(KEYFERRY_X4_STORAGE_PROVISIONING AND NOT KEYFERRY_BOARD STREQUAL "x4_classic")
    message(FATAL_ERROR "Private partition provisioning is X4 Classic only")
endif()
if(KEYFERRY_BOARD STREQUAL "x4_classic")
    set(KEYFERRY_X4_SDK_WRITE_DISABLED ON CACHE INTERNAL "X4 Classic offline build")
    set(KEYFERRY_X4_PARTITION_TABLE
        "${CMAKE_CURRENT_LIST_DIR}/../../x4-classic/partitions-x4c-keyferry.csv"
        CACHE FILEPATH "X4 Classic partition derivative CSV")
    if(NOT IS_ABSOLUTE "${KEYFERRY_X4_PARTITION_TABLE}" OR
       NOT EXISTS "${KEYFERRY_X4_PARTITION_TABLE}" OR
       IS_DIRECTORY "${KEYFERRY_X4_PARTITION_TABLE}")
        message(FATAL_ERROR "X4 Classic requires -DKEYFERRY_X4_PARTITION_TABLE=<absolute CSV path>")
    endif()
    if(KEYFERRY_POINTER_EXTENDED OR KEYFERRY_FILE_HANDOFF OR KEYFERRY_MSC_SIZE_PROBE OR
       NOT KEYFERRY_BLE_HID_SPIKE STREQUAL "off")
        message(FATAL_ERROR "X4 Classic only supports composite USB keyboard and relative mouse")
    endif()
    set(KEYFERRY_RESOURCE_ONLY ON)
    file(TO_CMAKE_PATH "${KEYFERRY_X4_PARTITION_TABLE}" KEYFERRY_X4_PARTITION_PATH)
    set(KEYFERRY_X4_PARTITION_DEFAULTS "${CMAKE_BINARY_DIR}/x4-partitions.defaults")
    file(WRITE "${KEYFERRY_X4_PARTITION_DEFAULTS}"
        "CONFIG_PARTITION_TABLE_CUSTOM_FILENAME=\"${KEYFERRY_X4_PARTITION_PATH}\"\n")
endif()
if(KEYFERRY_BOARD_HANDHELD)
    if(KEYFERRY_FILE_HANDOFF OR KEYFERRY_MSC_SIZE_PROBE)
        message(FATAL_ERROR
            "Handheld file handoff is not supported: its layout and capacity are untested")
    endif()
    list(APPEND EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/../handheld/kf_handheld")
endif()
if(KEYFERRY_BOARD_NOTE4)
    if(KEYFERRY_FILE_HANDOFF OR KEYFERRY_MSC_SIZE_PROBE)
        message(FATAL_ERROR "USB file builds are not supported on the NOTE4")
    endif()
    if(KEYFERRY_NOTE4_TEST)
        message(FATAL_ERROR "The NOTE4 test commands belong in note4/check, never beside the bridge")
    endif()
    list(APPEND EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/../note4/kf_note4")
endif()

if(KEYFERRY_BOARD STREQUAL "m5stack_atoms3_lite")
    if(KEYFERRY_FILE_HANDOFF OR KEYFERRY_MSC_SIZE_PROBE)
        message(FATAL_ERROR "AtomS3 Lite file capacity is unmeasured; file builds are unsupported")
    endif()
    if(NOT KEYFERRY_POINTER_EXTENDED)
        message(FATAL_ERROR "AtomS3 Lite requires the extended pointer personality")
    endif()
endif()
if(KEYFERRY_GENERIC)
    if(KEYFERRY_RESOURCE_ONLY OR KEYFERRY_PRIVATE_HEADER)
        message(FATAL_ERROR "Generic builds cannot be X4, resource-only or carry private credentials")
    endif()
    if(KEYFERRY_MSC_SIZE_PROBE OR NOT KEYFERRY_BLE_HID_SPIKE STREQUAL "off")
        message(FATAL_ERROR "Generic builds cannot be probes")
    endif()
    add_compile_definitions(KEYFERRY_GENERIC=1)
endif()
if(KEYFERRY_RESOURCE_ONLY)
    if(KEYFERRY_PRIVATE_HEADER)
        message(FATAL_ERROR "Resource-only builds cannot use private credentials")
    endif()
    set(PROJECT_VER "0.0.0-probe.resources")
    if(KEYFERRY_X4_STORAGE_PROVISIONING)
        set(PROJECT_VER "0.0.0-probe.x4-provision")
        add_compile_definitions(KEYFERRY_X4_STORAGE_PROVISIONING=1)
    endif()
endif()
if(KEYFERRY_RESOURCE_ONLY OR KEYFERRY_GENERIC)
    set(KEYFERRY_PRIVATE_HEADER "${CMAKE_CURRENT_LIST_DIR}/spikes/resource_only.h")
endif()
find_program(KEYFERRY_CARGO_EXECUTABLE cargo REQUIRED)
if(KEYFERRY_PRIVATE_HEADER)
    get_filename_component(KEYFERRY_PRIVATE_HEADER
        "${KEYFERRY_PRIVATE_HEADER}" ABSOLUTE)
    if(NOT EXISTS "${KEYFERRY_PRIVATE_HEADER}" OR
       IS_DIRECTORY "${KEYFERRY_PRIVATE_HEADER}")
        message(FATAL_ERROR "Explicit private device header is absent or invalid")
    endif()
    file(SIZE "${KEYFERRY_PRIVATE_HEADER}" KEYFERRY_PRIVATE_HEADER_SIZE)
    if(KEYFERRY_PRIVATE_HEADER_SIZE LESS 1 OR
       KEYFERRY_PRIVATE_HEADER_SIZE GREATER 16384)
        message(FATAL_ERROR "Explicit private device header has an invalid size")
    endif()
    if(KEYFERRY_RESOURCE_ONLY OR KEYFERRY_GENERIC)
        file(MAKE_DIRECTORY "${KEYFERRY_PRIVATE_CONFIG_DIR}")
        configure_file("${KEYFERRY_PRIVATE_HEADER}"
            "${KEYFERRY_PRIVATE_CONFIG_DIR}/keyferry_hil_private.h" COPYONLY)
    else()
        get_filename_component(KEYFERRY_PRIVATE_CONFIG_DIR
            "${KEYFERRY_PRIVATE_HEADER}" DIRECTORY)
    endif()
else()
    find_program(KEYFERRY_PYTHON_EXECUTABLE python REQUIRED)
    if(DEFINED ENV{KEYFERRY_PAIRING_BUNDLE})
        set(KEYFERRY_PAIRING_BUNDLE "$ENV{KEYFERRY_PAIRING_BUNDLE}")
    else()
        set(KEYFERRY_PAIRING_BUNDLE "${KEYFERRY_WORKSPACE_ROOT}/secrets/first-hil")
    endif()
    file(GLOB_RECURSE KEYFERRY_PAIRING_INPUTS CONFIGURE_DEPENDS
        "${KEYFERRY_PAIRING_BUNDLE}/*"
        "${KEYFERRY_WORKSPACE_ROOT}/tools/keyferry-pairing/src/*.rs"
        "${KEYFERRY_WORKSPACE_ROOT}/crates/keyferry-core/src/*.rs"
        "${KEYFERRY_WORKSPACE_ROOT}/crates/keyferry-gateway/src/*.rs"
        "${KEYFERRY_WORKSPACE_ROOT}/crates/keyferry-local-management/src/*.rs"
        "${KEYFERRY_WORKSPACE_ROOT}/crates/keyferry-protocol/src/*.rs")
    list(APPEND KEYFERRY_PAIRING_INPUTS
        "${KEYFERRY_WORKSPACE_ROOT}/Cargo.lock"
        "${KEYFERRY_WORKSPACE_ROOT}/Cargo.toml"
        "${KEYFERRY_WORKSPACE_ROOT}/rust-toolchain.toml"
        "${KEYFERRY_WORKSPACE_ROOT}/tools/keyferry-pairing/Cargo.toml"
        "${KEYFERRY_WORKSPACE_ROOT}/crates/keyferry-core/Cargo.toml"
        "${KEYFERRY_WORKSPACE_ROOT}/crates/keyferry-gateway/Cargo.toml"
        "${KEYFERRY_WORKSPACE_ROOT}/crates/keyferry-local-management/Cargo.toml"
        "${KEYFERRY_WORKSPACE_ROOT}/crates/keyferry-protocol/Cargo.toml"
        "${KEYFERRY_WORKSPACE_ROOT}/scripts/materialize_private_config.py")
endif()

list(APPEND SDKCONFIG_DEFAULTS
    "${CMAKE_CURRENT_LIST_DIR}/sdkconfig.defaults"
    "${KEYFERRY_BOARD_SDKCONFIG_DEFAULTS}")
if(KEYFERRY_X4_PARTITION_DEFAULTS)
    list(APPEND SDKCONFIG_DEFAULTS "${KEYFERRY_X4_PARTITION_DEFAULTS}")
endif()
if(KEYFERRY_MSC_SIZE_PROBE)
    list(APPEND SDKCONFIG_DEFAULTS
        "${CMAKE_CURRENT_LIST_DIR}/spikes/sdkconfig.msc-size.defaults")
endif()
if(KEYFERRY_MSC_MEMORY_PROBE)
    list(APPEND SDKCONFIG_DEFAULTS
        "${CMAKE_CURRENT_LIST_DIR}/spikes/sdkconfig.msc-memory.defaults")
endif()
if(KEYFERRY_FILE_HANDOFF)
    list(APPEND SDKCONFIG_DEFAULTS
        "${CMAKE_CURRENT_LIST_DIR}/spikes/sdkconfig.msc-size.defaults"
        "${CMAKE_CURRENT_LIST_DIR}/spikes/sdkconfig.msc-memory.defaults"
        "${CMAKE_CURRENT_LIST_DIR}/spikes/sdkconfig.file.defaults")
    if(KEYFERRY_BOARD STREQUAL "waveshare_geek_v1_1_reference")
        list(APPEND SDKCONFIG_DEFAULTS
            "${CMAKE_CURRENT_LIST_DIR}/spikes/sdkconfig.file-waveshare.defaults")
    endif()
endif()

if(EXISTS "${KEYFERRY_BOARD_DIR}/partitions.csv")
    list(APPEND SDKCONFIG_DEFAULTS "${KEYFERRY_BOARD_DIR}/sdkconfig.partitions.defaults")
endif()

if(KEYFERRY_BLE_HID_SPIKE STREQUAL "security" OR
   KEYFERRY_BLE_HID_SPIKE STREQUAL "hid")
    list(APPEND SDKCONFIG_DEFAULTS
        "${CMAKE_CURRENT_LIST_DIR}/spikes/sdkconfig.security.defaults")
endif()
if(KEYFERRY_BLE_HID_SPIKE STREQUAL "hid")
    list(APPEND SDKCONFIG_DEFAULTS
        "${CMAKE_CURRENT_LIST_DIR}/spikes/sdkconfig.hid.defaults")
elseif(NOT KEYFERRY_BLE_HID_SPIKE STREQUAL "off" AND
       NOT KEYFERRY_BLE_HID_SPIKE STREQUAL "security")
    message(FATAL_ERROR
        "Unsupported KEYFERRY_BLE_HID_SPIKE=${KEYFERRY_BLE_HID_SPIKE}; "
        "expected off, security, or hid"
    )
endif()

if(KEYFERRY_X4_PARTITION_DEFAULTS)
    include("${CMAKE_CURRENT_LIST_DIR}/../../x4-classic/deny_sdk_flash.cmake")
endif()
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
if(KEYFERRY_BOARD_HANDHELD)
    # COMPONENTS stands in for MINIMAL_BUILD: main, the handheld shell and their dependencies.
    # The shell's managed display/touch stack is locked per board so other boards' lock is untouched.
    set(COMPONENTS main kf_handheld)
    idf_build_set_property(DEPENDENCIES_LOCK "${KEYFERRY_BOARD_DIR}/dependencies.lock")
    include("${CMAKE_CURRENT_LIST_DIR}/../cmake/handheld_usb_audio.cmake")
    keyferry_enable_handheld_usb_audio()  # the handheld's Microphone function
elseif(KEYFERRY_BOARD_NOTE4)
    set(COMPONENTS main kf_note4)  # stands in for MINIMAL_BUILD, as above
    idf_build_set_property(DEPENDENCIES_LOCK "${KEYFERRY_BOARD_DIR}/dependencies.lock")
elseif(KEYFERRY_X4_PARTITION_DEFAULTS)
    keyferry_x4_guard_bootloader_subproject()
    set(COMPONENTS main esp_driver_spi espcoredump)
else()
    idf_build_set_property(MINIMAL_BUILD ON)
endif()
project(keyferry_hil_endpoint)
if(KEYFERRY_X4_PARTITION_DEFAULTS)
    keyferry_x4_disable_sdk_flash()
    # Match the former main-task budget. The policy verifier alone uses 9440 bytes
    # with the pinned compiler. Keep at least 12 KiB for callers, crypto and USB.
    file(STRINGS "${CMAKE_CURRENT_LIST_DIR}/main/x4_policy.h" x4_stack
         REGEX "^#define KEYFERRY_X4_PROVISIONING_STACK_BYTES [0-9]+$")
    string(REGEX MATCH "[0-9]+$" x4_stack "${x4_stack}")
    math(EXPR x4_max_frame "${x4_stack} - 12288")
    idf_component_get_property(x4_config kf_config_store COMPONENT_LIB)
    target_compile_options(${x4_config} PRIVATE "-Werror=stack-usage=${x4_max_frame}")
    if(NOT "${IDF_VERSION_MAJOR}.${IDF_VERSION_MINOR}.${IDF_VERSION_PATCH}" VERSION_EQUAL "6.0.3")
        message(FATAL_ERROR "The X4 Classic app requires ESP-IDF v6.0.3")
    endif()
    if(NOT CONFIG_BOOTLOADER_RESERVE_RTC_SIZE EQUAL 16 OR
       NOT CONFIG_BOOTLOADER_CUSTOM_RESERVE_RTC_SIZE EQUAL 0)
        message(FATAL_ERROR "X4 Classic requires the 16-byte reader bootloader RTC reservation")
    endif()
endif()
if(KEYFERRY_X4_PARTITION_DEFAULTS AND
   NOT CONFIG_PARTITION_TABLE_FILENAME STREQUAL KEYFERRY_X4_PARTITION_PATH)
    message(FATAL_ERROR "X4 Classic sdkconfig must use the requested partition table")
endif()
if(KEYFERRY_BOARD_HANDHELD)
    idf_component_get_property(KEYFERRY_HANDHELD_LIB kf_handheld COMPONENT_LIB)
    target_compile_definitions(${KEYFERRY_HANDHELD_LIB} PRIVATE KEYFERRY_HANDHELD_KEYFERRY=1)
endif()

if((KEYFERRY_MSC_SIZE_PROBE OR KEYFERRY_FILE_HANDOFF) AND
   NOT CONFIG_TINYUSB_MSC_ENABLED)
    message(FATAL_ERROR "MSC build requires an MSC-enabled sdkconfig")
elseif(NOT KEYFERRY_MSC_SIZE_PROBE AND NOT KEYFERRY_FILE_HANDOFF AND
       NOT KEYFERRY_BOARD_HANDHELD AND CONFIG_TINYUSB_MSC_ENABLED)
    message(FATAL_ERROR
        "MSC sdkconfig cannot be reused as a production HIL image")
elseif(KEYFERRY_BOARD_HANDHELD AND NOT CONFIG_TINYUSB_MSC_ENABLED)
    # The handheld's USB Drive function serves mass storage; the bridge's own file handoff
    # stays gated off on this board (above).
    message(FATAL_ERROR "Handheld builds need the board's MSC-enabled sdkconfig")
endif()
if(KEYFERRY_MSC_MEMORY_PROBE OR KEYFERRY_FILE_HANDOFF)
    if(NOT CONFIG_PARTITION_TABLE_FILENAME STREQUAL
            "spikes/partitions.msc-memory.csv")
        message(FATAL_ERROR
            "MSC memory probe requires the relocated candidate partition table")
    endif()
elseif(CONFIG_PARTITION_TABLE_FILENAME STREQUAL
        "spikes/partitions.msc-memory.csv")
    message(FATAL_ERROR
        "Candidate MSC partition table cannot be reused in another build")
endif()
if(KEYFERRY_FILE_HANDOFF)
    if(NOT CONFIG_MBEDTLS_DYNAMIC_BUFFER OR
       NOT CONFIG_MBEDTLS_SSL_IN_CONTENT_LEN EQUAL 16384 OR
       NOT CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN EQUAL 4096)
        message(FATAL_ERROR
            "File handoff requires on-demand TLS buffers with unchanged record limits")
    endif()
    if(KEYFERRY_BOARD STREQUAL "waveshare_geek_v1_1_reference")
        if(NOT CONFIG_SPIRAM OR NOT CONFIG_SPIRAM_MODE_QUAD OR
           NOT CONFIG_SPIRAM_SPEED_40M OR
           NOT CONFIG_SPIRAM_USE_CAPS_ALLOC OR
           NOT CONFIG_SPIRAM_IGNORE_NOTFOUND)
            message(FATAL_ERROR
                "Waveshare file handoff requires guarded quad PSRAM caps allocation")
        endif()
    elseif(CONFIG_SPIRAM)
        message(FATAL_ERROR
            "PSRAM is untested on this file-handoff board")
    endif()
endif()

if(KEYFERRY_MSC_SIZE_PROBE OR KEYFERRY_FILE_HANDOFF OR KEYFERRY_BOARD_HANDHELD)
    # app_main (synthetic read-only medium) or the handheld's USB Drive serves mass storage.
    include("${CMAKE_CURRENT_LIST_DIR}/../cmake/esp_tinyusb_without_msc_adapter.cmake")
    keyferry_strip_esp_tinyusb_msc_adapter()
endif()
