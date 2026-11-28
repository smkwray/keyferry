# Keep the stock utility in its original IDF component and linker region.
set(upstream "${idf_path}/components/bootloader_support/src/bootloader_utility.c")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${upstream}")
file(READ "${upstream}" utility)
string(REPLACE "\r\n" "\n" utility "${utility}")
string(SHA256 utility_sha "${utility}")
if(NOT utility_sha STREQUAL "3255f24b8dbcd437dd24b4b64e4a4bc6cd5e9cdbb2ab716e8c3a702875df9a94")
    message(FATAL_ERROR "Unexpected ESP-IDF v5.5.5 bootloader utility source")
endif()

string(REPLACE [=[
    if (start_index == TEST_APP_INDEX) {
        if (check_anti_rollback(&bs->test) && try_load_partition(&bs->test, &image_data)) {
            load_image(&image_data);
        } else {
            ESP_LOGE(TAG, "No bootable test partition in the partition table");
            bootloader_reset();
        }
    }

]=] "" utility "${utility}")
string(REPLACE [=[
    if (check_anti_rollback(&bs->test) && try_load_partition(&bs->test, &image_data)) {
        ESP_LOGW(TAG, "Falling back to test app as only bootable partition");
        load_image(&image_data);
    }

]=] "" utility "${utility}")
string(REPLACE [=[
// Copy loaded segments to RAM, set up caches for mapped segments, and start application.
]=] [=[
// The selector has verified and loaded this image without running OTA selection.
void __attribute__((noreturn)) kf_start_verified_image(const esp_image_metadata_t *image_data)
{
    bootloader_common_reset_rtc_retain_mem();
    load_image(image_data);
    bootloader_reset();
}

// Copy loaded segments to RAM, set up caches for mapped segments, and start application.
]=] utility "${utility}")

if(utility MATCHES "No bootable test partition|Falling back to test app" OR
   NOT utility MATCHES "kf_start_verified_image")
    message(FATAL_ERROR "Could not apply the X4 Classic bootloader utility changes")
endif()
set(patched "${CMAKE_CURRENT_BINARY_DIR}/bootloader_utility.c")
file(CONFIGURE OUTPUT "${patched}" CONTENT "${utility}" @ONLY)
idf_component_get_property(support bootloader_support COMPONENT_LIB)
get_target_property(sources ${support} SOURCES)
if(NOT sources MATCHES "(^|;)${upstream}(;|$)")
    message(FATAL_ERROR "ESP-IDF bootloader utility was not registered in bootloader_support")
endif()
list(REMOVE_ITEM sources "${upstream}")
set_property(TARGET ${support} PROPERTY SOURCES "${sources};${patched}")
