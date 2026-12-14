set(srcs
    "usb_uart_bridge_main.c"
    "spinel_iid_mux.c"
    "cmd_mode_parser.c"
    "bridge_ctrl_fsm.c"
)

if(CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP)
    set(ZIGBEE_NCP_DIR "${CMAKE_CURRENT_LIST_DIR}/../prebuilt"
        CACHE PATH "Directory containing prebuilt libzigbee_ncp.a and include/zigbee_ncp_ffi.h")
    set(ZIGBEE_NCP_LIB "${ZIGBEE_NCP_DIR}/libzigbee_ncp.a"
        CACHE FILEPATH "Path to prebuilt libzigbee_ncp.a static library")
    set(ZIGBEE_NCP_INCLUDE_DIR "${ZIGBEE_NCP_DIR}/include")

    if(NOT EXISTS "${ZIGBEE_NCP_LIB}")
        message(FATAL_ERROR
            "CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP is enabled, but ZIGBEE_NCP_LIB was not found at: ${ZIGBEE_NCP_LIB}. "
            "Run scripts/fetch_zigbee_ncp.sh to download the pinned zigbee-host release artifact, "
            "or pass -DZIGBEE_NCP_DIR=/path/to/prebuilt (or -DZIGBEE_NCP_LIB=/path/to/libzigbee_ncp.a).")
    endif()
    if(NOT EXISTS "${ZIGBEE_NCP_INCLUDE_DIR}/zigbee_ncp_ffi.h")
        message(FATAL_ERROR
            "CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP is enabled, but zigbee_ncp_ffi.h was not found at: "
            "${ZIGBEE_NCP_INCLUDE_DIR}/zigbee_ncp_ffi.h. "
            "Run scripts/fetch_zigbee_ncp.sh to download the pinned zigbee-host release artifact.")
    endif()

    list(APPEND srcs "zigbee_ncp_task.c")
    idf_component_register(
        SRCS ${srcs}
        INCLUDE_DIRS "." "${ZIGBEE_NCP_INCLUDE_DIR}"
        PRIV_REQUIRES
            app_update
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

    add_prebuilt_library(zigbee_ncp "${ZIGBEE_NCP_LIB}")
    target_link_libraries(${COMPONENT_LIB} PRIVATE zigbee_ncp)
else()
    idf_component_register(
        SRCS ${srcs}
        INCLUDE_DIRS "."
    )
endif()
