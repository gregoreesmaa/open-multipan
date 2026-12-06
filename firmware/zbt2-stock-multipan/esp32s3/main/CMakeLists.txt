set(srcs
    "usb_uart_bridge_main.c"
    "spinel_iid_mux.c"
    "cmd_mode_parser.c"
    "bridge_ctrl_fsm.c"
)

if(CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP)
    list(APPEND srcs "zigbee_ncp_task.c")
    idf_component_register(
        SRCS ${srcs}
        INCLUDE_DIRS "."
        PRIV_REQUIRES
            esp_driver_gpio
            esp_driver_uart
            esp_app_format
            esp_event
            esp_hw_support
            esp_ringbuf
            esp_rom
            esp_timer
            esp_tinyusb
            nvs_flash
            soc
    )

    set(ZIGBEE_NCP_LIB "${CMAKE_CURRENT_LIST_DIR}/../prebuilt/libzigbee_ncp.a"
        CACHE FILEPATH "Path to prebuilt libzigbee_ncp.a static library")
    if(NOT EXISTS "${ZIGBEE_NCP_LIB}")
        message(FATAL_ERROR
            "CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP is enabled, but ZIGBEE_NCP_LIB was not found at: ${ZIGBEE_NCP_LIB}. "
            "Build libzigbee_ncp.a for xtensa-esp32s3-espidf or pass -DZIGBEE_NCP_LIB=/path/to/libzigbee_ncp.a.")
    endif()
    add_prebuilt_library(zigbee_ncp "${ZIGBEE_NCP_LIB}")
    target_link_libraries(${COMPONENT_LIB} PRIVATE zigbee_ncp)
else()
    idf_component_register(
        SRCS ${srcs}
        INCLUDE_DIRS "."
    )
endif()
