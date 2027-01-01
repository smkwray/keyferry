idf_component_register(SRCS "main.cpp" PRIV_REQUIRES kf_note4)
if(KEYFERRY_NOTE4_BRIDGE)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE KEYFERRY_NOTE4_BRIDGE=1)
endif()
