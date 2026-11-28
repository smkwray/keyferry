# IDF captures this program into its esptool build recipes. It accepts only
# offline image operations, including when a build target bypasses idf.py.
set(ENV{ESPTOOL_WRAPPER} "${CMAKE_CURRENT_LIST_DIR}/deny_sdk_flash.py")

function(keyferry_x4_guard_bootloader_subproject)
    idf_build_set_property(EXTRA_CMAKE_ARGS
        "-DCMAKE_PROJECT_INCLUDE_BEFORE=${CMAKE_CURRENT_FUNCTION_LIST_FILE}" APPEND)
endfunction()

function(keyferry_x4_disable_sdk_flash)
    # Remove every write destination from IDF-generated manifests.
    if(NOT TARGET flash OR NOT TARGET app-flash)
        message(FATAL_ERROR "Cannot verify the X4 Classic SDK flash guard for this build")
    endif()
    foreach(target flash app-flash bootloader-flash partition-table-flash otadata-flash
                   encrypted-flash encrypted-app-flash encrypted-bootloader-flash
                   encrypted-partition-table-flash encrypted-otadata-flash erase-flash erase_flash)
        if(TARGET ${target})
            set_target_properties(${target} PROPERTIES
                IMAGES "" ENCRYPTED_IMAGES "" NON_ENCRYPTED_IMAGES "" FLASH_FILE "" FLASH_ENTRY "")
        endif()
    endforeach()
endfunction()
