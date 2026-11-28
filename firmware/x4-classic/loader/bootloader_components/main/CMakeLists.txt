idf_component_register(SRCS "bootloader_start.c" "kf_boot_select.c"
                       PRIV_INCLUDE_DIRS "${CMAKE_CURRENT_BINARY_DIR}" "${CMAKE_BINARY_DIR}/.."
                       REQUIRES bootloader bootloader_support PRIV_REQUIRES hal spi_flash)

idf_build_get_property(scripts BOOTLOADER_LINKER_SCRIPT)
target_linker_script(${COMPONENT_LIB} INTERFACE "${scripts}")
target_link_libraries(${COMPONENT_LIB} INTERFACE "-u bootloader_hooks_include")

# The selector resumes after the image loader has used the app's IRAM.
set_source_files_properties(kf_boot_select.c PROPERTIES
    COMPILE_OPTIONS "-include;esp_attr.h" COMPILE_DEFINITIONS "KF_BOOT_LOAD_ATTR=IRAM_ATTR")

idf_build_get_property(idf_path IDF_PATH)
idf_build_get_property(python PYTHON)
target_include_directories(${COMPONENT_LIB} PRIVATE "${idf_path}/components/bootloader/subproject/main")
get_filename_component(repo "${CMAKE_CURRENT_LIST_DIR}/../../../../.." ABSOLUTE)
set(checker "${repo}/scripts/check_x4c_partitions.py")
set(table "${repo}/firmware/x4-classic/partitions-x4c-keyferry.csv")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${checker}" "${table}")
execute_process(COMMAND "${python}" "${checker}" --table "${table}"
                --header "${CMAKE_CURRENT_BINARY_DIR}/kf_table.h"
                COMMAND_ERROR_IS_FATAL ANY)

include(patch_utility.cmake)
