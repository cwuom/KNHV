add_executable(KNHV_NativeReleaseRuntimeTests
    tests/native_release_runtime_test.cpp
    src/vmx/nested_vmx_bridge.cpp
    src/vmx/native_first_exit.cpp
    src/vmx/native_launch_recovery_prepare.cpp
    src/vmx/native_cet_bootstrap.cpp
    src/vmx/vmx_diagnostics.cpp
    src/nested/native_msr_entry_binding.cpp
    src/nested/native_vmx_abort.cpp
    src/nested/nested_vmcs.cpp
    src/nested/nested_entry.cpp)
knhv_set_artifact_layout(KNHV_NativeReleaseRuntimeTests program)
target_include_directories(KNHV_NativeReleaseRuntimeTests SYSTEM BEFORE PRIVATE
    ${_knhv_toolchain_includes}
    "${WDK_ROOT}/Include/${WDK_INC_VERSION}/km")
target_include_directories(KNHV_NativeReleaseRuntimeTests PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/vmx")
target_link_directories(KNHV_NativeReleaseRuntimeTests PRIVATE
    ${_knhv_user_toolchain_libdirs})
target_compile_definitions(KNHV_NativeReleaseRuntimeTests PRIVATE
    KNHV_NATIVE_HOST_MEMORY=1 _AMD64_ AMD64 _KERNEL_MODE)
target_compile_options(KNHV_NativeReleaseRuntimeTests PRIVATE
    /W4 /WX /EHs /EHc- /GR /GS /permissive- /std:c++17 /utf-8
    /Gy /Gw /Zc:inline /FIwarning.h
    "/FI${CMAKE_CURRENT_SOURCE_DIR}/tests/native_release_runtime_fixture/hardware.h")
set_property(TARGET KNHV_NativeReleaseRuntimeTests PROPERTY
    MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
# unexecuted kernel dependencies fail immediately if a tested path reaches them
set(_knhv_release_boundaries
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/native_release_runtime_fixture/boundaries.rsp")
target_link_options(KNHV_NativeReleaseRuntimeTests PRIVATE
    /DEBUG /OPT:REF /INCREMENTAL:NO "@${_knhv_release_boundaries}")
set_property(TARGET KNHV_NativeReleaseRuntimeTests APPEND PROPERTY
    LINK_DEPENDS "${_knhv_release_boundaries}")
if(_knhv_saved_cxx_standard_libraries)
    target_link_libraries(KNHV_NativeReleaseRuntimeTests PRIVATE
        ${_knhv_test_standard_libraries})
endif()
add_test(NAME KNHV_NativeReleaseRuntime COMMAND KNHV_NativeReleaseRuntimeTests)
set_tests_properties(KNHV_NativeReleaseRuntime PROPERTIES TIMEOUT 60)
add_test(NAME KNHV_NativeReleaseUnexpectedBoundary
    COMMAND "${CMAKE_COMMAND}"
        "-DPROGRAM=$<TARGET_FILE:KNHV_NativeReleaseRuntimeTests>"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/native_release_runtime_fixture/check_boundary.cmake")
set_tests_properties(KNHV_NativeReleaseUnexpectedBoundary PROPERTIES TIMEOUT 60)
