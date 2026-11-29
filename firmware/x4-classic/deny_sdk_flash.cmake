if(CMAKE_SCRIPT_MODE_FILE)
    message(FATAL_ERROR "X4 Classic SDK flash targets are disabled. Use a verified X4 Classic install/restore package.")
endif()

include_guard(GLOBAL)

# IDF captures this program into its esptool build recipes. It accepts only
# offline image operations, including when a build target bypasses idf.py.
set(ENV{ESPTOOL_WRAPPER} "${CMAKE_CURRENT_LIST_DIR}/deny_sdk_flash.py")

function(keyferry_x4_sdk_device_target target result)
    if(target MATCHES "(^|[-_])(flash|erase|dfu|otadata)([-_]|$)|^(monitor|merge[-_]bin)$")
        set(${result} TRUE PARENT_SCOPE)
    else()
        set(${result} FALSE PARENT_SCOPE)
    endif()
endfunction()

# Forward the original arguments, including literal semicolons in IDF's
# command lines. Expanding ARGV or ARGN as a list would split them.
macro(keyferry_x4_forward builtin)
    set(kf_call "${builtin}(")
    set(kf_count_var ARGC)
    math(EXPR kf_last "${${kf_count_var}} - 1")
    foreach(kf_index RANGE ${kf_last})
        set(kf_arg "${ARGV${kf_index}}")
        set(kf_delim "=")
        while(kf_arg MATCHES "\\]${kf_delim}\\]")
            string(APPEND kf_delim "=")
        endwhile()
        string(APPEND kf_call " [${kf_delim}[${kf_arg}]${kf_delim}]")
    endforeach()
    cmake_language(EVAL CODE "${kf_call})")
endmacro()

# Intercept both SDK forms before CMake generates any device recipe. IDF 5
# supplies recipes on the target itself. IDF 6 also attaches POST_BUILD commands.
function(add_custom_target target)
    keyferry_x4_sdk_device_target("${target}" refused)
    if(refused)
        set_property(GLOBAL APPEND PROPERTY KEYFERRY_X4_REFUSED_TARGETS "${target}")
        _add_custom_target("${target}" COMMAND "${CMAKE_COMMAND}"
            -P "${CMAKE_CURRENT_FUNCTION_LIST_FILE}" VERBATIM)
    else()
        keyferry_x4_forward(_add_custom_target)
    endif()
endfunction()

function(add_custom_command)
    if(ARGV0 STREQUAL "TARGET")
        keyferry_x4_sdk_device_target("${ARGV1}" refused)
        if(refused)
            return()
        endif()
    endif()
    keyferry_x4_forward(_add_custom_command)
endfunction()

function(keyferry_x4_guard_bootloader_subproject)
    idf_build_set_property(EXTRA_CMAKE_ARGS
        "-DCMAKE_PROJECT_INCLUDE_BEFORE=${CMAKE_CURRENT_FUNCTION_LIST_FILE}" APPEND)
endfunction()

function(keyferry_x4_disable_sdk_flash)
    # Remove every write destination from IDF-generated manifests.
    if(NOT TARGET flash OR NOT TARGET app-flash)
        message(FATAL_ERROR "Cannot verify the X4 Classic SDK flash guard for this build")
    endif()
    get_property(targets GLOBAL PROPERTY KEYFERRY_X4_REFUSED_TARGETS)
    foreach(target IN LISTS targets)
        set_target_properties(${target} PROPERTIES
            IMAGES "" ENCRYPTED_IMAGES "" NON_ENCRYPTED_IMAGES "" FLASH_FILE "" FLASH_ENTRY "")
    endforeach()
endfunction()
