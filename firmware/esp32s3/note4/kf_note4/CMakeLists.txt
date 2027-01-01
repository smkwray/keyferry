idf_component_register(SRCS "src/app.cpp" "src/board.cpp" "src/chime.cpp" "src/dashboard.cpp" "src/deck.cpp" "src/network.cpp"
                            "src/panel.cpp" "src/screens.cpp" "src/settings.cpp" "src/setup.cpp" "src/update.cpp" "src/voice.cpp"
                       INCLUDE_DIRS "include"
                       PRIV_REQUIRES app_update esp-tls esp_adc esp_app_format esp_driver_gpio esp_driver_i2c esp_driver_i2s
                                     esp_driver_spi esp_driver_usb_serial_jtag esp_event esp_hal_usb esp_netif
                                     esp_system esp_timer esp_wifi lwip mbedtls nvs_flash)
# The image also holds the Keyferry bridge.
if(KEYFERRY_BOARD_NOTE4 OR KEYFERRY_NOTE4_BRIDGE)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE KEYFERRY_NOTE4_BRIDGE=1)
endif()
# Lets the attached computer press the buttons and read the screen. For test benches only: such a
# build lets that computer approve things.
if(KEYFERRY_NOTE4_TEST)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE KEYFERRY_NOTE4_TEST=1)
endif()
