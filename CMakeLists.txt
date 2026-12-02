cmake_minimum_required(VERSION 3.18)

project(KNHV LANGUAGES C CXX)

# Keep the compilation database available to CMake Tools and other IDEs even
# when a caller does not provide a cache option explicitly.
if(NOT DEFINED CMAKE_EXPORT_COMPILE_COMMANDS OR
   CMAKE_EXPORT_COMPILE_COMMANDS STREQUAL "")
    set(CMAKE_EXPORT_COMPILE_COMMANDS ON CACHE BOOL
        "Generate compile_commands.json for IDE tooling" FORCE)
endif()

# CMake adds user-mode Debug switches to every MSVC target.  Remove switches
# that are invalid or noisy for a WDK driver before the target is created
if(MSVC)
    function(knhv_strip_msvc_flag variable_name flag_regex)
        if(DEFINED ${variable_name})
            set(_knhv_flags "${${variable_name}}")
            separate_arguments(_knhv_flags WINDOWS_COMMAND
                               "${_knhv_flags}")
            list(FILTER _knhv_flags EXCLUDE REGEX "${flag_regex}")
            list(JOIN _knhv_flags " " _knhv_flags_text)
            set(${variable_name} "${_knhv_flags_text}" CACHE STRING
                "MSVC flags filtered for the WDK target" FORCE)
        endif()
    endfunction()

    knhv_strip_msvc_flag(CMAKE_C_FLAGS_DEBUG "^[/-]RTC1$")
    knhv_strip_msvc_flag(CMAKE_CXX_FLAGS "^[/-]GR$")
    knhv_strip_msvc_flag(CMAKE_CXX_FLAGS "^[/-]EHsc$")
    knhv_strip_msvc_flag(CMAKE_CXX_FLAGS_DEBUG "^[/-]RTC1$")
    knhv_strip_msvc_flag(CMAKE_EXE_LINKER_FLAGS_DEBUG
                               "^[/-]INCREMENTAL$")
endif()

if(NOT WIN32)
    message(FATAL_ERROR "KNHV is a Windows kernel driver and requires the Windows WDK")
endif()

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR
   (CMAKE_CXX_COMPILER_ARCHITECTURE_ID AND
    NOT CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "x64"))
    message(FATAL_ERROR "KNHV requires an AMD64/x64 Windows kernel toolchain")
endif()

# MASM is supplied by the MSVC/WDK toolchain. Do not hard-code a Visual
# Studio installation path; CMake resolves ml64 from the selected developer
# environment (or a caller may pass CMAKE_ASM_MASM_COMPILER explicitly).
if(NOT CMAKE_ASM_MASM_COMPILER)
    set(CMAKE_ASM_MASM_COMPILER ml64)
endif()
enable_language(ASM_MASM)

# WDK path. FindWdk.cmake auto-detects the latest installed WDK. A caller can
# select a particular kit with -DWDK_CONTENT_ROOT=... without editing files.
set(WDK_CONTENT_ROOT "" CACHE PATH "Windows Kits root (for example C:/Program Files (x86)/Windows Kits/10)")
if(WDK_CONTENT_ROOT)
    set(ENV{WDKContentRoot} "${WDK_CONTENT_ROOT}")
endif()
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
find_package(WDK REQUIRED)

# CMake launched outside a Visual Studio developer shell does not always
# populate MSVC's implicit standard-header search path. Derive the compiler
# include directory instead of relying on process-global INCLUDE variables.
set(_knhv_toolchain_includes "")
set(_knhv_user_toolchain_libdirs "")
if(MSVC AND CMAKE_CXX_COMPILER)
    get_filename_component(_knhv_msvc_bin
                           "${CMAKE_CXX_COMPILER}" DIRECTORY)
    get_filename_component(_knhv_msvc_host_bin
                           "${_knhv_msvc_bin}" DIRECTORY)
    get_filename_component(_knhv_msvc_bin_root
                           "${_knhv_msvc_host_bin}" DIRECTORY)
    get_filename_component(_knhv_msvc_root
                           "${_knhv_msvc_bin_root}" DIRECTORY)
    set(_knhv_msvc_include "${_knhv_msvc_root}/include")
    if(EXISTS "${_knhv_msvc_include}")
        list(APPEND _knhv_toolchain_includes
             "${_knhv_msvc_include}")
    endif()
    set(_knhv_msvc_lib "${_knhv_msvc_root}/lib/x64")
    if(EXISTS "${_knhv_msvc_lib}")
        list(APPEND _knhv_user_toolchain_libdirs
             "${_knhv_msvc_lib}")
    endif()
endif()
if(WDK_INC_VERSION AND
   EXISTS "${WDK_ROOT}/Include/${WDK_INC_VERSION}/ucrt")
    list(APPEND _knhv_toolchain_includes
         "${WDK_ROOT}/Include/${WDK_INC_VERSION}/ucrt")
endif()
if(WDK_INC_VERSION)
    foreach(_knhv_wdk_user_subdir IN ITEMS shared um)
        set(_knhv_wdk_user_include
            "${WDK_ROOT}/Include/${WDK_INC_VERSION}/${_knhv_wdk_user_subdir}")
        if(EXISTS "${_knhv_wdk_user_include}")
            list(APPEND _knhv_toolchain_includes
                 "${_knhv_wdk_user_include}")
        endif()
    endforeach()
endif()
if(WDK_LIB_VERSION)
    foreach(_knhv_wdk_user_lib_subdir IN ITEMS um ucrt)
        set(_knhv_wdk_user_lib
            "${WDK_ROOT}/Lib/${WDK_LIB_VERSION}/${_knhv_wdk_user_lib_subdir}/x64")
        if(EXISTS "${_knhv_wdk_user_lib}")
            list(APPEND _knhv_user_toolchain_libdirs
                 "${_knhv_wdk_user_lib}")
        endif()
    endforeach()
endif()

option(KNHV_SIGN "Sign the driver as a post-build step" OFF)
option(KNHV_BUILD_TESTS "Build the user-mode C++ contract/smoke test" ON)
option(KNHV_BUILD_BENCHMARKS
       "Build host-only benchmark executables with explicit hardware gates" ON)
option(KNHV_BUILD_PREFLIGHT
       "Build the read-only capability and ownership preflight executable" ON)
option(KNHV_BUILD_CPU_MATRIX
       "Build the read-only per-processor capability matrix executable" ON)
option(KNHV_BUILD_WHP_BROKER
       "Build the read-only WHP capability broker executable" ON)
option(KNHV_BUILD_EVIDENCE_TOOL
       "Build the host-only target evidence package tool" ON)
option(KNHV_FAULT_INJECTION
       "Enable deterministic launch fault injection for isolated tests" OFF)
option(KNHV_RUN_NATIVE_L2_PROBE
       "Run the private hardware L2 probe after the first VMCS01 CPUID exit" OFF)
option(KNHV_NATIVE_HOST_MEMORY
       "Use owned host page tables and per-CPU physical windows on an isolated target" OFF)
set(KNHV_TEST_FAIL_CPU "-1" CACHE STRING
    "Logical processor index used by fault injection (-1 disables it)")
set(KNHV_TEST_FAIL_STAGE "0" CACHE STRING
    "Fault injection stage number (0 disables it)")
set(KNHV_BUILD_ID "0" CACHE STRING
    "Numeric build identifier embedded in crash telemetry")
set(KNHV_SIGNTOOL "" CACHE FILEPATH "Path to signtool.exe (required when KNHV_SIGN=ON)")
set(KNHV_SIGN_CERT "" CACHE FILEPATH "PFX containing the signing private key (required when KNHV_SIGN=ON)")
set(KNHV_SIGN_PASSWORD "" CACHE STRING "PFX password (optional; avoid storing secrets in CMake cache)")
set(KNHV_SIGN_TIMESTAMP_URL "" CACHE STRING "RFC3161 timestamp URL (optional for test certificates)")

# keep generated images separate from CMake's internal files so a build tree
# can be copied to a test target without collecting intermediate objects
set(KNHV_ARTIFACT_ROOT "" CACHE PATH
    "Root directory for classified build artifacts")
if(KNHV_ARTIFACT_ROOT)
    file(TO_CMAKE_PATH "${KNHV_ARTIFACT_ROOT}" _knhv_artifact_root)
    # the empty generator expression prevents multi-config CMake from adding
    # another configuration directory to an explicitly selected root
    set(_knhv_artifact_root "${_knhv_artifact_root}/$<0:>")
elseif(CMAKE_CONFIGURATION_TYPES)
    set(_knhv_artifact_root "${CMAKE_BINARY_DIR}/$<CONFIG>")
else()
    set(_knhv_artifact_root "${CMAKE_BINARY_DIR}")
endif()
set(_knhv_program_output_directory "${_knhv_artifact_root}/bin")
set(_knhv_driver_output_directory "${_knhv_artifact_root}/sys")
set(_knhv_symbol_output_directory "${_knhv_artifact_root}")

function(knhv_set_artifact_layout target artifact_kind)
    if(artifact_kind STREQUAL "driver")
        set(_knhv_runtime_output "${_knhv_driver_output_directory}")
    elseif(artifact_kind STREQUAL "program")
        set(_knhv_runtime_output "${_knhv_program_output_directory}")
    else()
        message(FATAL_ERROR "unknown KNHV artifact kind: ${artifact_kind}")
    endif()
    set_target_properties(${target} PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${_knhv_runtime_output}"
            PDB_OUTPUT_DIRECTORY "${_knhv_symbol_output_directory}")
endfunction()

# sources
set(SOURCES
        src/core/main.cpp
        src/core/vmm.cpp
        src/core/vmm_state.cpp
        src/vmx/vmx_features.cpp
        src/vmx/vmx_diagnostics.cpp
        src/vmx/vmx_crash.cpp
        src/vmx/vmx_teardown_state.cpp
        src/vmx/vmx_exit.cpp
        src/vmx/vmx_vmcs.cpp
        src/vmx/vmx_launch.cpp
        src/vmx/native_vmcs_switch.cpp
        src/vmx/native_l2_backing.cpp
        src/vmx/native_l2_probe.cpp
        src/vmx/native_host_memory.cpp
        src/vmx/native_host_bootstrap.cpp
        src/vmx/native_physical_window.cpp
        src/vmx/vmx_stop.cpp
        src/vmx/native_stop_call.cpp
        src/vmx/vmx_capability_model.cpp
        src/vmx/vmx_probe_preflight.cpp
        src/vmx/vmx_probe_address_capture.cpp
        src/time/vmx_probe_timer.cpp
        src/vmx/nested_capability_probe.cpp
        src/vmx/nested_vmx_decoder.cpp
        src/vmx/vmx_decode_model.cpp
        src/vmx/nested_vmx_bridge.cpp
        src/vmx/native_operand_binding.cpp
        src/vmx/native_invalidation.cpp
        src/vmx/native_teardown.cpp
        src/vmx/native_cet_bootstrap.cpp
        src/vmx/native_cet_user.cpp
        src/vmx/native_handoff_mapping.cpp
        src/vmx/native_return_preflight.cpp
        src/vmx/native_stop_freeze.cpp
        src/vmx/native_launch_freeze.cpp
        src/vmx/native_launch_retarget.cpp
        src/vmx/native_launch_receipt.cpp
        src/vmx/native_launch_source.cpp
        src/vmx/native_launch_source_read.cpp
        src/vmx/native_launch_recovery_prepare.cpp
        src/vmx/native_launch_recovery_packet.cpp
        src/vmx/native_launch_recovery.cpp
        src/vmx/native_launch_attempt.cpp
        src/vmx/native_first_exit.cpp
        src/vmx/native_nested_entry.cpp
        src/vmx/native_nested_runtime.cpp
        src/vmx/native_entry_start.cpp
        src/vmx/native_nmi_delivery.cpp
        src/vmx/native_nmi_kick.cpp
        src/vmx/native_nested_exit.cpp
        src/vmx/native_private_stop.cpp
        src/vmx/native_vmx_completion.cpp
        src/vmx/native_vmx_msr_handler.cpp
        src/vmx/native_msr_list_binding.cpp
        src/vmx/native_msr_live_capture.cpp
        src/vmx/native_msr_exit_store.cpp
        src/vmx/native_msr_exit_load.cpp
        src/vmx/native_msr_entry_binding.cpp
        src/vmx/native_msr_exit_binding.cpp
        src/vmx/native_vmx_abort.cpp
        src/vmx/native_host_capability_capture.cpp
        src/nested/nested_vmcs.cpp
        src/nested/nested_persistence.cpp
        src/nested/native_l2_guest.cpp
        src/nested/native_l2_continue.cpp
        src/nested/native_l2_continue_commit.cpp
        src/nested/vmx_probe_guest.cpp
        src/nested/vmx_probe_payload.cpp
        src/nested/vmx_arch_rules.cpp
        src/nested/nested_memory.cpp
        src/nested/guest_memory_walk.cpp
        src/nested/nested_instructions.cpp
        src/nested/nested_entry.cpp
        src/nested/native_guest_memory.cpp
        src/nested/native_vmcs02.cpp
        src/nested/native_entry_event.cpp
        src/nested/native_msr_lists.cpp
        src/nested/native_msr_transfer.cpp
        src/nested/native_msr_live.cpp
        src/nested/native_msr_host_runtime.cpp
        src/nested/native_msr_entry_shadow.cpp
        src/nested/native_msr_entry_binding.cpp
        src/nested/native_msr_entry_failure.cpp
        src/nested/native_msr_exit_binding.cpp
        src/nested/native_vmx_abort.cpp
        src/nested/native_vmx_msrs.cpp
        src/nested/native_vmx_profile.cpp
        src/nested/native_vmexit.cpp
        src/nested/native_reflection.cpp
        src/nested/native_reflection_commit.cpp
        src/nested/native_host12.cpp
        src/nested/native_host_capabilities.cpp
        src/ept/ept_model.cpp
        src/ept/vmx_probe_ept.cpp
        src/ept/ept_cpu_ack.cpp
        src/ept/ept12_walk.cpp
        src/nested/nested_runtime.cpp
        src/nested/nested_admission.cpp
        src/asm/vmx_entry.asm
        src/asm/vmx_instructions.asm
        src/asm/vmx_launch.asm
        src/asm/native_launch_recovery.asm
        src/asm/native_l2_entry.asm
        src/asm/native_msr_access.asm
        src/asm/native_root_msr.inc
        src/asm/native_root_nmi.inc
        src/asm/native_nmi_kick.inc
        src/asm/native_nmi_ack.inc
        src/asm/native_cet_handoff.inc
        src/asm/native_ssp_bridge.inc
        src/asm/native_xstate_transfer.inc
        src/asm/native_l2_asm.inc
        src/asm/vmx_asm.inc
        src/include/common.h
        src/include/knhv_logging.h
        src/include/vmm.h
        src/include/vmm_internal.h
        src/include/vmx.h
        src/include/vmx_contract.h
        src/include/knhv_vmx_capability.h
        src/include/knhv_nested.h
        src/include/knhv_nested_runtime.h
        src/include/knhv_nested_admission.h
        src/vmx/nested_vmx_internal.h
)

# MASM does not always emit include dependencies for Ninja. Keep the shared
# ABI include attached to every assembly object so offset changes rebuild all
# consumers.
set(_knhv_asm_contract "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/vmx_asm.inc")
set_source_files_properties(
        src/asm/vmx_entry.asm
        src/asm/vmx_instructions.asm
        src/asm/vmx_launch.asm
        src/asm/native_l2_entry.asm
        tests/native_root_nmi_asm.asm
        tests/native_nmi_kick_asm.asm
        PROPERTIES OBJECT_DEPENDS "${_knhv_asm_contract}")
set_property(SOURCE src/asm/native_l2_entry.asm APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_l2_asm.inc")
set_property(SOURCE src/asm/vmx_entry.asm tests/native_vm_entry_asm.asm tests/native_root_nmi_asm.asm tests/native_nmi_kick_asm.asm
        APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_vm_entry.inc")
set_property(SOURCE src/asm/vmx_entry.asm tests/native_root_msr_asm.asm tests/native_nmi_guard_asm.asm
        APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_root_msr.inc")
set_property(SOURCE src/asm/vmx_entry.asm tests/native_root_nmi_asm.asm tests/native_nmi_kick_asm.asm
        APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_root_nmi.inc")
set_property(SOURCE src/asm/vmx_entry.asm tests/native_nmi_kick_asm.asm
        APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_nmi_kick.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_nmi_ack.inc")
set_property(SOURCE src/asm/vmx_launch.asm src/asm/vmx_entry.asm tests/native_call_asm.asm
        APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_call.inc")
set_property(SOURCE src/asm/vmx_launch.asm tests/native_call_asm.asm tests/native_far_call_asm.asm
        APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_far_call.inc")
set_property(SOURCE src/asm/vmx_launch.asm tests/native_launch_frame_asm.asm
        APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_launch_frame.inc")
set_property(SOURCE src/asm/vmx_launch.asm tests/native_launch_frame_asm.asm
        APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_launch_stack.inc")
set_property(SOURCE src/asm/vmx_launch.asm tests/native_launch_attempt_asm.asm
        APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_launch_attempt.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_far_call.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_xstate_transfer.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/vmx_asm.inc")
set_property(SOURCE src/asm/vmx_launch.asm tests/native_return_preflight_asm.asm
        APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_return_preflight.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_far_call.inc")
set_property(SOURCE src/asm/vmx_entry.asm tests/native_first_exit_asm.asm
        APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_first_exit.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/vmx_asm.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_vm_entry.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_xstate_transfer.inc")
set_property(SOURCE src/asm/vmx_entry.asm src/asm/vmx_launch.asm src/asm/native_launch_recovery.asm
        tests/native_launch_recovery_asm.asm APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_launch_recovery.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_root_nmi.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_xstate_transfer.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/vmx_asm.inc")
set_property(SOURCE src/asm/vmx_entry.asm tests/native_teardown_asm.asm
        APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/vmx_asm.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_cet_handoff.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_handoff.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_teardown.inc")
set_property(SOURCE src/asm/vmx_entry.asm tests/native_ssp_bridge_asm.asm
        APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/vmx_asm.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_ssp_bridge.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_vm_entry.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_root_nmi.inc")
set_property(SOURCE src/asm/vmx_entry.asm tests/native_xstate_transfer_asm.asm
        APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/vmx_asm.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_xstate_transfer.inc")
set_property(SOURCE src/asm/vmx_entry.asm tests/native_nmi_guard_asm.asm
        APPEND PROPERTY OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/vmx_asm.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_nmi_guard.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_root_nmi.inc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/native_vm_entry.inc")

# The MSVC toolchain may populate these variables with user-mode CRT libraries.
# Capture them for the contract test, but keep them empty while the WDK driver
# target is created so NODEFAULTLIB remains effective at link time.
set(_knhv_saved_c_standard_libraries "${CMAKE_C_STANDARD_LIBRARIES}")
set(_knhv_saved_cxx_standard_libraries "${CMAKE_CXX_STANDARD_LIBRARIES}")
set(CMAKE_C_STANDARD_LIBRARIES "")
set(CMAKE_CXX_STANDARD_LIBRARIES "")
wdk_add_driver(KNHV ${SOURCES})
knhv_set_artifact_layout(KNHV driver)
if(_knhv_toolchain_includes)
    target_include_directories(KNHV SYSTEM BEFORE PRIVATE
                               ${_knhv_toolchain_includes})
endif()
target_include_directories(KNHV PRIVATE
                           "${CMAKE_CURRENT_SOURCE_DIR}/src/include")

# A kernel image has no user-mode CRT.  An empty runtime property prevents
# CMake from adding /MDd or /MD to the WDK target
if(MSVC)
    set_property(TARGET KNHV PROPERTY MSVC_RUNTIME_LIBRARY "")
endif()

# Kernel-only C/C++ options belong on the driver target.  Keeping them out of
# the user-mode contract test avoids contradictory MSVC switches such as
# /EHsc followed by /EHs-c- and /GS followed by /GS-, while the MASM source is
# still protected by the language-qualified expressions below.
target_compile_options(KNHV PRIVATE
        "$<$<COMPILE_LANGUAGE:C,CXX>:/utf-8>"
        "$<$<COMPILE_LANGUAGE:C,CXX>:/W4>"
        "$<$<COMPILE_LANGUAGE:C,CXX>:/WX>"
        "$<$<COMPILE_LANGUAGE:C,CXX>:/EHs-c->"
        "$<$<COMPILE_LANGUAGE:C,CXX>:/GS->"
        # MSVC's option spelling is case-sensitive here: /Zc (lowercase c).
        # Using /ZC makes cl parse it as /Z plus stray switches, disables
        # extensions, and causes WDK 28000 headers to fail on anonymous structs.
        "$<$<COMPILE_LANGUAGE:C,CXX>:/Zc:wchar_t->"
        "$<$<COMPILE_LANGUAGE:C,CXX>:/std:c++17>"
)
target_compile_definitions(KNHV PRIVATE
        KNHV_BUILD_ID=${KNHV_BUILD_ID}
        KNHV_RUN_NATIVE_L2_PROBE=$<BOOL:${KNHV_RUN_NATIVE_L2_PROBE}>
        KNHV_NATIVE_HOST_MEMORY=$<BOOL:${KNHV_NATIVE_HOST_MEMORY}>)
if(KNHV_FAULT_INJECTION)
    target_compile_definitions(KNHV PRIVATE
            KNHV_TEST_FAIL_CPU=${KNHV_TEST_FAIL_CPU}
            KNHV_TEST_FAIL_STAGE=${KNHV_TEST_FAIL_STAGE})
endif()

# link. WDK targets point at the selected kit, so no machine-specific library
# directory is needed here.
target_link_libraries(KNHV
        WDK::NTOSKRNL
        WDK::HAL
)
if(TARGET WDK::WDMSEC)
    target_link_libraries(KNHV WDK::WDMSEC)
endif()

# Keep the WDK-provided GsDriverEntry startup wrapper (it initializes the
# kernel-mode security cookie and calls DriverEntry). Always emit a linker PDB
# alongside the SYS, including Release builds, so WinDbg can resolve symbols.
set_property(TARGET KNHV APPEND_STRING PROPERTY LINK_FLAGS " /INTEGRITYCHECK /DEBUG")

# Signing is opt-in. An unsigned build remains useful for static analysis and
# avoids silently selecting an unrelated certificate from the local machine.
if(KNHV_SIGN)
    if(NOT KNHV_SIGNTOOL OR NOT EXISTS "${KNHV_SIGNTOOL}")
        message(FATAL_ERROR "KNHV_SIGN=ON requires a valid KNHV_SIGNTOOL path")
    endif()
    if(NOT KNHV_SIGN_CERT OR NOT EXISTS "${KNHV_SIGN_CERT}")
        message(FATAL_ERROR "KNHV_SIGN=ON requires a valid KNHV_SIGN_CERT path")
    endif()

    set(_knhv_sign_args sign /v /fd SHA256)
    if(KNHV_SIGN_PASSWORD)
        list(APPEND _knhv_sign_args /p "${KNHV_SIGN_PASSWORD}")
    endif()
    if(KNHV_SIGN_TIMESTAMP_URL)
        list(APPEND _knhv_sign_args /tr "${KNHV_SIGN_TIMESTAMP_URL}" /td SHA256)
    endif()
    list(APPEND _knhv_sign_args /f "${KNHV_SIGN_CERT}" "$<TARGET_FILE:KNHV>")

    add_custom_command(
            TARGET KNHV
            POST_BUILD
            COMMAND "${KNHV_SIGNTOOL}" ${_knhv_sign_args}
            COMMENT "Signing ${PROJECT_NAME}.sys"
            VERBATIM
    )
endif()

# The contract test is a normal user-mode executable.  It intentionally does
# not include WDK headers or execute VMX instructions; it validates the
# kernel/assembly ABI and can optionally exercise the installed service on an
# isolated test machine.  Keeping it as a separate target prevents
# /kernel,/NODEFAULTLIB driver flags from leaking into the test binary.
if(KNHV_BUILD_TESTS)
    enable_testing()
    add_executable(KNHV_ContractTests
            tests/vmx_contract_test.cpp
            tests/vmx_probe_ept_test.cpp
            tests/vmx_probe_round_trip_test.cpp
            tests/test_support.cpp
            tests/source_contract_test.cpp
            tests/runtime_contract_test.cpp
            tests/nested_model_test.cpp
            tests/nested_model_support.cpp
            tests/vmx_decode_model_test.cpp
            tests/guest_memory_walk_test.cpp
            tests/vmx_arch_semantics_test.cpp
            tests/native_selector_snapshot_test.cpp
            tests/native_vmcs_switch_test.cpp
            tests/native_vmcs_state_test.cpp
            tests/native_vmcs02_test.cpp
            tests/native_vmexit_test.cpp
            tests/native_reflection_test.cpp
            tests/native_reflection_commit_test.cpp
            tests/native_host12_test.cpp
            tests/native_host_capabilities_test.cpp
            tests/native_entry_validation_test.cpp
            tests/native_entry_event_test.cpp
            tests/native_vmx_msrs_test.cpp
            tests/native_vmx_profile_test.cpp
            tests/native_msr_fault_test.cpp
            tests/native_msr_lists_test.cpp
            tests/native_msr_preflight_test.cpp
            tests/native_msr_transfer_test.cpp
            tests/native_msr_live_test.cpp
            tests/native_msr_store_memory_test.cpp
            tests/native_msr_host_runtime_test.cpp
            tests/native_tsc_aux_test.cpp
            tests/native_debugctl_capability_test.cpp
            tests/native_msr_entry_shadow_test.cpp
            tests/native_msr_entry_binding_test.cpp
            tests/native_msr_entry_failure_test.cpp
            tests/native_msr_exit_binding_test.cpp
            tests/native_vmx_abort_test.cpp
            tests/native_root_msr_test.cpp
            tests/native_root_nmi_test.cpp
            tests/native_nmi_delivery_test.cpp
            tests/native_nmi_window_test.cpp
            tests/native_nmi_kick_test.cpp
            tests/native_nmi_kick_asm_test.cpp
            tests/native_nmi_step_test.cpp
            tests/native_nmi_injection_test.cpp
            tests/native_nmi_transfer_test.cpp
            tests/native_nmi_injection_asm_test.cpp
            tests/native_retirement_test.cpp
            tests/native_vmx_completion_test.cpp
            tests/native_vmxe_test.cpp
            tests/native_l2_guest_test.cpp
            tests/native_l2_continue_test.cpp
            tests/native_l2_continue_commit_test.cpp
            tests/native_l2_transition_test.cpp
            tests/native_l2_execution_test.cpp
            tests/native_l2_root_test.cpp
            tests/native_vm_entry_test.cpp
            tests/native_entry_start_test.cpp
            tests/native_startup_preparation_test.cpp
            tests/native_root_capture_plan_test.cpp
            tests/native_published_profile_test.cpp
            tests/native_host_paging_test.cpp
            tests/native_host_state_test.cpp
            tests/native_memory_test.cpp
            tests/native_guest_memory_test.cpp
            tests/native_operand_dispatch_test.cpp
            tests/native_invalidation_test.cpp
            tests/native_invalidation_asm.asm
            tests/native_teardown_test.cpp
            tests/native_sealed_teardown_test.cpp
            tests/native_cet_bootstrap_test.cpp
            tests/native_cet_user_state_test.cpp
            tests/native_cet_user_msr_test.cpp
            tests/native_cet_user_transfer_test.cpp
            tests/native_ssp_program_test.cpp
            tests/native_ssp_bridge_asm_test.cpp
            tests/native_ssp_bridge_wiring_test.cpp
            tests/native_ssp_bridge_asm.asm
            tests/native_handoff_test.cpp
            tests/native_nmi_guard_test.cpp
            tests/native_private_stop_test.cpp
            tests/native_nmi_guard_asm.asm
            tests/native_handoff_mapping_test.cpp
            tests/native_call_layout_test.cpp
            tests/native_far_call_test.cpp
            tests/native_far_call_asm.asm
            tests/native_launch_frame_test.cpp
            tests/native_launch_frame_asm.asm
            tests/native_launch_commit_test.cpp
            tests/native_launch_recovery_program_test.cpp
            tests/native_launch_recovery_asm_test.cpp
            tests/native_launch_recovery_asm.asm
            tests/native_launch_retarget_test.cpp
            tests/native_source_paging_test.cpp
            tests/native_launch_attempt_test.cpp
            tests/native_launch_attempt_asm_test.cpp
            tests/native_launch_attempt_asm.asm
            tests/native_first_exit_test.cpp
            tests/native_first_exit_asm_test.cpp
            tests/native_first_exit_asm.asm
            tests/native_cpu_freeze_test.cpp
            tests/native_return_proof_test.cpp
            tests/native_return_validation_test.cpp
            tests/native_return_mapping_test.cpp
            tests/native_stop_freeze_test.cpp
            tests/native_return_preflight_test.cpp
            tests/native_return_preflight_asm.asm
            tests/native_nested_release_test.cpp
            tests/native_call_asm.asm
            tests/native_teardown_asm.asm
            tests/native_vm_entry_asm.asm
            tests/native_root_msr_asm.asm
            tests/native_root_nmi_asm.asm
            tests/native_nmi_kick_asm.asm
            src/asm/native_msr_access.asm
            src/asm/native_l2_entry.asm
            tests/native_restore_test.cpp
            tests/native_xstate_layout_test.cpp
            tests/native_xstate_cpuid_test.cpp
            tests/native_xstate_transition_test.cpp
            tests/native_xstate_preservation_test.cpp
            tests/native_cet_supervisor_state_test.cpp
            tests/native_xstate_transfer_test.cpp
            tests/native_xstate_transfer_asm.asm
            tests/launch_rejection_test.cpp
            tests/nested_admission_test.cpp
            tests/provider_v2_test.cpp
            tests/owner_observation_model_test.cpp
            tests/target_evidence_model_test.cpp
            tests/target_evidence_codec_test.cpp
            tests/target_evidence_signature_test.cpp
            tests/target_evidence_writer_test.cpp
            tests/target_snapshot_test.cpp
            tests/target_snapshot_codec_test.cpp
            tests/target_snapshot_gate_test.cpp
            tests/target_collector_test.cpp
            tests/ept_time_model_test.cpp
            tests/ept_cpu_ack_test.cpp
            tests/ept12_walk_test.cpp
            tests/nested_tsc_model_test.cpp
            tests/vmcs02_model_test.cpp
            tests/vmcs_shadow_model_test.cpp
            tests/iommu_model_test.cpp
            tests/exit_model_test.cpp
            tests/cpu_policy_model_test.cpp
            tests/cpu_matrix_model_test.cpp
            tests/vmx_capability_model_test.cpp
            tests/vmx_probe_capture_test.cpp
            tests/vpid_model_test.cpp
            tests/whp_model_test.cpp
            tests/interrupt_model_test.cpp
            tests/nested_entry_test.cpp
            tests/nested_persistence_test.cpp
            src/provider/provider_selection.cpp
            src/provider/provider_v2.cpp
            src/provider/owner_observation.cpp
            src/validation/target_evidence.cpp
            src/validation/target_evidence_codec.cpp
            src/validation/target_evidence_signature.cpp
            src/validation/target_evidence_writer.cpp
            src/validation/target_snapshot.cpp
            src/validation/target_snapshot_codec.cpp
            src/validation/target_snapshot_gate.cpp
            src/validation/target_collector.cpp
            src/include/knhv_target_evidence_signature.h
            src/include/knhv_target_evidence_writer.h
            src/include/knhv_target_snapshot.h
            src/include/knhv_target_snapshot_codec.h
            src/include/knhv_target_snapshot_gate.h
            src/include/knhv_target_collector.h
            src/ept/ept_model.cpp
            src/ept/vmx_probe_ept.cpp
            src/ept/ept_cpu_ack.cpp
            src/ept/ept12_walk.cpp
            src/time/time_contract.cpp
            src/time/nested_tsc.cpp
            src/time/vmx_probe_timer.cpp
            src/vmx/vmx_probe_preflight.cpp
            src/nested/vmcs02_model.cpp
            src/nested/native_l2_guest.cpp
            src/nested/vmcs_shadow_model.cpp
            src/iommu/iommu_model.cpp
            src/exit/exit_model.cpp
            src/vmx/cpu_policy_model.cpp
            src/vmx/cpu_matrix_model.cpp
            src/vmx/vmx_capability_model.cpp
            src/vmx/vmx_decode_model.cpp
            src/nested/nested_runtime.cpp
            src/nested/nested_admission.cpp
            src/vmx/vpid_model.cpp
            src/whp/whp_model.cpp
            src/interrupt/interrupt_model.cpp
            src/nested/nested_vmcs.cpp
            src/nested/nested_persistence.cpp
            src/nested/vmx_arch_rules.cpp
            src/nested/nested_memory.cpp
            src/nested/guest_memory_walk.cpp
            src/nested/native_guest_memory.cpp
            src/nested/native_l2_continue.cpp
            src/nested/native_l2_continue_commit.cpp
            src/nested/native_vmcs02.cpp
            src/nested/native_entry_event.cpp
            src/nested/native_msr_lists.cpp
            src/nested/native_msr_transfer.cpp
            src/nested/native_msr_live.cpp
            src/nested/native_msr_host_runtime.cpp
            src/nested/native_msr_entry_shadow.cpp
            src/nested/native_msr_entry_binding.cpp
            src/nested/native_msr_entry_failure.cpp
            src/nested/native_msr_exit_binding.cpp
            src/nested/native_vmx_abort.cpp
            src/nested/native_vmx_msrs.cpp
            src/nested/native_vmx_profile.cpp
            src/nested/native_vmexit.cpp
            src/nested/native_reflection.cpp
            src/nested/native_reflection_commit.cpp
            src/nested/native_host12.cpp
            src/nested/native_host_capabilities.cpp
            src/nested/vmx_probe_guest.cpp
            src/nested/vmx_probe_payload.cpp
            src/nested/nested_instructions.cpp
            src/nested/nested_entry.cpp
            src/boot/boot_contract.cpp)
    knhv_set_artifact_layout(KNHV_ContractTests program)
    if(_knhv_toolchain_includes)
        target_include_directories(KNHV_ContractTests SYSTEM BEFORE PRIVATE
                                   ${_knhv_toolchain_includes})
    endif()
    target_include_directories(KNHV_ContractTests PRIVATE
                               "${CMAKE_CURRENT_SOURCE_DIR}/src/include"
                               "${CMAKE_CURRENT_SOURCE_DIR}/src/nested"
                               "${CMAKE_CURRENT_SOURCE_DIR}/src/asm"
                               "${CMAKE_CURRENT_SOURCE_DIR}/HV_PROBE_TESTER"
                               "${CMAKE_CURRENT_SOURCE_DIR}/preflight"
                               "${CMAKE_CURRENT_SOURCE_DIR}/src/boot")
    if(_knhv_user_toolchain_libdirs)
        target_link_directories(KNHV_ContractTests PRIVATE
                                ${_knhv_user_toolchain_libdirs})
    endif()
    target_compile_definitions(KNHV_ContractTests PRIVATE
            KNHV_SOURCE_ROOT="${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_options(KNHV_ContractTests PRIVATE
            "$<$<COMPILE_LANGUAGE:CXX>:/W4;/WX;/EHsc;/GR;/GS;/permissive-;/std:c++17>")
    if(MSVC)
        # keep the host test independent of machine-installed CRT DLLs
        set_property(TARGET KNHV_ContractTests PROPERTY
                     MSVC_RUNTIME_LIBRARY
                     "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        set_property(TARGET KNHV_ContractTests APPEND_STRING PROPERTY
                     LINK_FLAGS " /DEBUG /INCREMENTAL:NO")
    endif()
    target_link_libraries(KNHV_ContractTests PRIVATE advapi32 wintrust bcrypt)
    if(_knhv_saved_cxx_standard_libraries)
        set(_knhv_test_standard_libraries
            "${_knhv_saved_cxx_standard_libraries}")
        separate_arguments(_knhv_test_standard_libraries WINDOWS_COMMAND
                           "${_knhv_test_standard_libraries}")
        target_link_libraries(KNHV_ContractTests PRIVATE
                              ${_knhv_test_standard_libraries})
    endif()
    add_test(NAME KNHV_ContractTests
            COMMAND KNHV_ContractTests --root "${CMAKE_CURRENT_SOURCE_DIR}")
    include(cmake/NativeReleaseRuntimeTests.cmake)
    add_executable(KNHV_LaunchRuntimeTests
            tests/native_launch_runtime_test.cpp
            src/vmx/native_launch_freeze.cpp
            src/vmx/native_launch_receipt.cpp
            src/vmx/native_launch_attempt.cpp
            src/vmx/native_first_exit.cpp)
    knhv_set_artifact_layout(KNHV_LaunchRuntimeTests program)
    if(_knhv_toolchain_includes)
        target_include_directories(KNHV_LaunchRuntimeTests SYSTEM BEFORE PRIVATE
                                   ${_knhv_toolchain_includes})
    endif()
    target_include_directories(KNHV_LaunchRuntimeTests BEFORE PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/native_launch_runtime_fixture"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/include")
    if(_knhv_user_toolchain_libdirs)
        target_link_directories(KNHV_LaunchRuntimeTests PRIVATE
                                ${_knhv_user_toolchain_libdirs})
    endif()
    target_compile_definitions(KNHV_LaunchRuntimeTests PRIVATE KNHV_NATIVE_HOST_MEMORY=1)
    target_compile_options(KNHV_LaunchRuntimeTests PRIVATE
            /W4 /WX /EHs /EHc- /GR /GS /permissive- /std:c++17 /utf-8)
    set_property(TARGET KNHV_LaunchRuntimeTests PROPERTY MSVC_RUNTIME_LIBRARY
                 "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    set_property(TARGET KNHV_LaunchRuntimeTests APPEND_STRING PROPERTY
                 LINK_FLAGS " /DEBUG /INCREMENTAL:NO")
    if(_knhv_saved_cxx_standard_libraries)
        target_link_libraries(KNHV_LaunchRuntimeTests PRIVATE ${_knhv_test_standard_libraries})
    endif()
    foreach(_knhv_launch_case IN ITEMS happy nmi-before-receipt nmi-before-publication
            nmi-before-mark nmi-after-mark bad-source fatal-tail missing-mark
            retarget-fail frame-reject early-abort stack-budget prebarrier-reject
            two-cpu released-peer nmi-high-before-receipt
            nmi-high-before-publication thunk-high-reject source-reject
            source-guard-outside source-release-fail source-guard-epoch source-guard-budget
            attempt-missing attempt-epoch attempt-frame attempt-selector attempt-format
            attempt-prepare-mode attempt-prepare-stale attempt-prepare-corrupt
            first-arm-root first-missing first-phase first-write-rip first-write-rsp
            first-epoch first-sequence first-live-rip first-live-rsp first-root-field
            first-root-read first-nmi-publish first-canonical-stale first-cet-update first-high-normal
            first-late-33 first-late-34 first-late-epoch first-late-41 first-late-owner first-late-nmi
            prebarrier-nested prebarrier-l2 prebarrier-diagnostics recovery-fail
            caller-reject binding-reject stale-prebarrier timeout-claimed-race
            freeze-timeout stale-caller stale-binding
            peer-drain-armed peer-drain-pending peer-drain-window peer-drain-retry
            peer-drain-late peer-drain-limit peer-drain-timeout peer-drain-diagnostics
            peer-drain-observed peer-drain-recover freeze-timeout-recover freeze-timeout-window
            freeze-reject-transient
            prebarrier-drain-ticket prebarrier-drain-owner prebarrier-drain-failed
            prebarrier-drain-l2 prebarrier-drain-diagnostics)
        add_test(NAME "KNHV_LaunchRuntime_${_knhv_launch_case}"
                 COMMAND KNHV_LaunchRuntimeTests "${_knhv_launch_case}")
        set_tests_properties("KNHV_LaunchRuntime_${_knhv_launch_case}" PROPERTIES TIMEOUT 60)
    endforeach()
    add_executable(KNHV_NativeLaunchRecoveryTests
            tests/native_launch_recovery_runtime_test.cpp
            src/vmx/native_launch_recovery.cpp
            src/vmx/vmx_capability_model.cpp)
    knhv_set_artifact_layout(KNHV_NativeLaunchRecoveryTests program)
    if(_knhv_toolchain_includes)
        target_include_directories(KNHV_NativeLaunchRecoveryTests SYSTEM BEFORE PRIVATE
                                   ${_knhv_toolchain_includes})
    endif()
    target_include_directories(KNHV_NativeLaunchRecoveryTests BEFORE PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/native_launch_recovery_fixture"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/include")
    if(_knhv_user_toolchain_libdirs)
        target_link_directories(KNHV_NativeLaunchRecoveryTests PRIVATE ${_knhv_user_toolchain_libdirs})
    endif()
    target_compile_definitions(KNHV_NativeLaunchRecoveryTests PRIVATE KNHV_NATIVE_HOST_MEMORY=1)
    target_compile_options(KNHV_NativeLaunchRecoveryTests PRIVATE
            /W4 /WX /EHs /EHc- /GR /GS /permissive- /std:c++17 /utf-8)
    set_property(TARGET KNHV_NativeLaunchRecoveryTests PROPERTY MSVC_RUNTIME_LIBRARY
                 "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    if(_knhv_saved_cxx_standard_libraries)
        target_link_libraries(KNHV_NativeLaunchRecoveryTests PRIVATE ${_knhv_test_standard_libraries})
    endif()
    add_test(NAME KNHV_NativeLaunchRecovery COMMAND KNHV_NativeLaunchRecoveryTests)
    set_tests_properties(KNHV_NativeLaunchRecovery PROPERTIES TIMEOUT 60)
    add_executable(KNHV_NativeLaunchRecoveryPrepareTests
            tests/native_launch_recovery_prepare_test.cpp
            src/vmx/native_launch_recovery_prepare.cpp
            src/vmx/vmx_capability_model.cpp)
    knhv_set_artifact_layout(KNHV_NativeLaunchRecoveryPrepareTests program)
    if(_knhv_toolchain_includes)
        target_include_directories(KNHV_NativeLaunchRecoveryPrepareTests SYSTEM BEFORE PRIVATE
                                   ${_knhv_toolchain_includes})
    endif()
    target_include_directories(KNHV_NativeLaunchRecoveryPrepareTests BEFORE PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/native_launch_recovery_prepare_fixture"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/include")
    if(_knhv_user_toolchain_libdirs)
        target_link_directories(KNHV_NativeLaunchRecoveryPrepareTests PRIVATE ${_knhv_user_toolchain_libdirs})
    endif()
    target_compile_definitions(KNHV_NativeLaunchRecoveryPrepareTests PRIVATE KNHV_NATIVE_HOST_MEMORY=1)
    target_compile_options(KNHV_NativeLaunchRecoveryPrepareTests PRIVATE
            /W4 /WX /EHs /EHc- /GR /GS /permissive- /std:c++17 /utf-8)
    set_property(TARGET KNHV_NativeLaunchRecoveryPrepareTests PROPERTY MSVC_RUNTIME_LIBRARY
                 "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    if(_knhv_saved_cxx_standard_libraries)
        target_link_libraries(KNHV_NativeLaunchRecoveryPrepareTests PRIVATE ${_knhv_test_standard_libraries})
    endif()
    add_test(NAME KNHV_NativeLaunchRecoveryPrepare COMMAND KNHV_NativeLaunchRecoveryPrepareTests)
    set_tests_properties(KNHV_NativeLaunchRecoveryPrepare PROPERTIES TIMEOUT 60)
    add_executable(KNHV_NativeLaunchRecoveryPacketTests
            tests/native_launch_recovery_packet_test.cpp
            src/vmx/native_launch_recovery_packet.cpp
            src/vmx/vmx_capability_model.cpp)
    knhv_set_artifact_layout(KNHV_NativeLaunchRecoveryPacketTests program)
    if(_knhv_toolchain_includes)
        target_include_directories(KNHV_NativeLaunchRecoveryPacketTests SYSTEM BEFORE PRIVATE
                                   ${_knhv_toolchain_includes})
    endif()
    target_include_directories(KNHV_NativeLaunchRecoveryPacketTests BEFORE PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/native_launch_recovery_packet_fixture"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/include")
    if(_knhv_user_toolchain_libdirs)
        target_link_directories(KNHV_NativeLaunchRecoveryPacketTests PRIVATE ${_knhv_user_toolchain_libdirs})
    endif()
    target_compile_definitions(KNHV_NativeLaunchRecoveryPacketTests PRIVATE KNHV_NATIVE_HOST_MEMORY=1)
    target_compile_options(KNHV_NativeLaunchRecoveryPacketTests PRIVATE
            /W4 /WX /EHs /EHc- /GR /GS /permissive- /std:c++17 /utf-8)
    set_property(TARGET KNHV_NativeLaunchRecoveryPacketTests PROPERTY MSVC_RUNTIME_LIBRARY
                 "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    if(_knhv_saved_cxx_standard_libraries)
        target_link_libraries(KNHV_NativeLaunchRecoveryPacketTests PRIVATE ${_knhv_test_standard_libraries})
    endif()
    add_test(NAME KNHV_NativeLaunchRecoveryPacket COMMAND KNHV_NativeLaunchRecoveryPacketTests)
    set_tests_properties(KNHV_NativeLaunchRecoveryPacket PROPERTIES TIMEOUT 60)
    add_executable(KNHV_NativeLaunchSourceTests
            tests/native_launch_source_test.cpp
            src/vmx/native_launch_source.cpp
            src/vmx/native_launch_source_read.cpp)
    knhv_set_artifact_layout(KNHV_NativeLaunchSourceTests program)
    if(_knhv_toolchain_includes)
        target_include_directories(KNHV_NativeLaunchSourceTests SYSTEM BEFORE PRIVATE
                                   ${_knhv_toolchain_includes})
    endif()
    target_include_directories(KNHV_NativeLaunchSourceTests BEFORE PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/native_launch_source_fixture"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/include")
    if(_knhv_user_toolchain_libdirs)
        target_link_directories(KNHV_NativeLaunchSourceTests PRIVATE
                                ${_knhv_user_toolchain_libdirs})
    endif()
    target_compile_definitions(KNHV_NativeLaunchSourceTests PRIVATE KNHV_NATIVE_HOST_MEMORY=1)
    target_compile_options(KNHV_NativeLaunchSourceTests PRIVATE
            /W4 /WX /EHs /EHc- /GR /GS /permissive- /std:c++17 /utf-8)
    set_property(TARGET KNHV_NativeLaunchSourceTests PROPERTY MSVC_RUNTIME_LIBRARY
                 "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    set_property(TARGET KNHV_NativeLaunchSourceTests APPEND_STRING PROPERTY
                 LINK_FLAGS " /DEBUG /INCREMENTAL:NO")
    if(_knhv_saved_cxx_standard_libraries)
        target_link_libraries(KNHV_NativeLaunchSourceTests PRIVATE ${_knhv_test_standard_libraries})
    endif()
    add_test(NAME KNHV_NativeLaunchSourceTests COMMAND KNHV_NativeLaunchSourceTests)
    set_tests_properties(KNHV_NativeLaunchSourceTests PROPERTIES TIMEOUT 60)
    add_executable(KNHV_NativeStopDiagnosticsTests
            tests/native_stop_diagnostics_test.cpp)
    knhv_set_artifact_layout(KNHV_NativeStopDiagnosticsTests program)
    if(_knhv_toolchain_includes)
        target_include_directories(KNHV_NativeStopDiagnosticsTests SYSTEM BEFORE PRIVATE
                                   ${_knhv_toolchain_includes})
    endif()
    target_include_directories(KNHV_NativeStopDiagnosticsTests BEFORE PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/native_stop_diagnostics_fixture"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/include"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/vmx")
    if(_knhv_user_toolchain_libdirs)
        target_link_directories(KNHV_NativeStopDiagnosticsTests PRIVATE ${_knhv_user_toolchain_libdirs})
    endif()
    target_compile_definitions(KNHV_NativeStopDiagnosticsTests PRIVATE KNHV_NATIVE_HOST_MEMORY=1)
    target_compile_options(KNHV_NativeStopDiagnosticsTests PRIVATE
            /W4 /WX /EHs /EHc- /GR /GS /permissive- /std:c++17 /utf-8)
    set_property(TARGET KNHV_NativeStopDiagnosticsTests PROPERTY MSVC_RUNTIME_LIBRARY
                 "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    if(_knhv_saved_cxx_standard_libraries)
        target_link_libraries(KNHV_NativeStopDiagnosticsTests PRIVATE ${_knhv_test_standard_libraries})
    endif()
    add_test(NAME KNHV_NativeStopDiagnostics COMMAND KNHV_NativeStopDiagnosticsTests)
    set_tests_properties(KNHV_NativeStopDiagnostics PROPERTIES TIMEOUT 60)
    find_program(KNHV_WINDOWS_POWERSHELL NAMES powershell.exe)
    if(KNHV_WINDOWS_POWERSHELL)
        add_test(NAME KNHV_NestedPerformanceGateTests
            COMMAND "${KNHV_WINDOWS_POWERSHELL}" -NoProfile -NonInteractive
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/nested_performance_gate_test.ps1"
                -FixtureDirectory "${CMAKE_CURRENT_BINARY_DIR}/performance-gate-fixtures")
        set_tests_properties(KNHV_NestedPerformanceGateTests PROPERTIES TIMEOUT 60)
        add_test(NAME KNHV_NativeVmxSmokeEvidenceTests
            COMMAND "${KNHV_WINDOWS_POWERSHELL}" -NoProfile -NonInteractive
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/native_vmx_smoke_evidence_test.ps1"
                -FixtureDirectory "${CMAKE_CURRENT_BINARY_DIR}/native-smoke-evidence-fixtures")
        set_tests_properties(KNHV_NativeVmxSmokeEvidenceTests PROPERTIES TIMEOUT 60)
        add_test(NAME KNHV_NativeVmxSmokeCaptureTests
            COMMAND "${KNHV_WINDOWS_POWERSHELL}" -NoProfile -NonInteractive
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/native_vmx_smoke_capture_test.ps1"
                -FixtureDirectory "${CMAKE_CURRENT_BINARY_DIR}/native-smoke-capture-fixtures")
        set_tests_properties(KNHV_NativeVmxSmokeCaptureTests PROPERTIES TIMEOUT 60)
    endif()

    add_executable(KNHV_NativeVmxProbe
            HV_PROBE_TESTER/native_vmx_probe.cpp)
    knhv_set_artifact_layout(KNHV_NativeVmxProbe program)
    if(_knhv_toolchain_includes)
        target_include_directories(KNHV_NativeVmxProbe SYSTEM BEFORE PRIVATE
                                   ${_knhv_toolchain_includes})
    endif()
    if(_knhv_user_toolchain_libdirs)
        target_link_directories(KNHV_NativeVmxProbe PRIVATE
                                ${_knhv_user_toolchain_libdirs})
    endif()
    target_compile_options(KNHV_NativeVmxProbe PRIVATE
            /W4 /WX /EHsc /GR /GS /permissive- /std:c++17)
    if(MSVC)
        # keep the native probe independent of machine-installed CRT DLLs
        set_property(TARGET KNHV_NativeVmxProbe PROPERTY
                     MSVC_RUNTIME_LIBRARY
                     "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        set_property(TARGET KNHV_NativeVmxProbe APPEND_STRING PROPERTY
                     LINK_FLAGS " /DEBUG /INCREMENTAL:NO")
    endif()
    if(_knhv_saved_cxx_standard_libraries)
        set(_knhv_native_probe_standard_libraries
            "${_knhv_saved_cxx_standard_libraries}")
        separate_arguments(_knhv_native_probe_standard_libraries WINDOWS_COMMAND
                           "${_knhv_native_probe_standard_libraries}")
        target_link_libraries(KNHV_NativeVmxProbe PRIVATE
                              ${_knhv_native_probe_standard_libraries})
    endif()
endif()

# The evidence tool is a host-only package encoder and gate reader. It uses
# Windows CNG for the envelope digest and never loads a driver or changes
# machine state.
if(KNHV_BUILD_EVIDENCE_TOOL)
    add_executable(KNHV_EvidenceTool
            tools/target_evidence_tool.cpp
            src/validation/target_evidence.cpp
            src/validation/target_evidence_codec.cpp
            src/validation/target_evidence_signature.cpp
            src/validation/target_evidence_writer.cpp
            src/validation/target_snapshot.cpp
            src/validation/target_snapshot_codec.cpp
            src/validation/target_snapshot_gate.cpp
            src/validation/target_collector.cpp
            src/provider/owner_observation.cpp
            src/vmx/cpu_matrix_model.cpp
            src/vmx/vmx_capability_model.cpp
            src/include/knhv_target_evidence.h
            src/include/knhv_target_evidence_codec.h
            src/include/knhv_target_evidence_signature.h
            src/include/knhv_target_evidence_writer.h
            src/include/knhv_target_snapshot.h
            src/include/knhv_target_snapshot_codec.h
            src/include/knhv_target_snapshot_gate.h
            src/include/knhv_target_collector.h
            src/include/knhv_cpu_matrix.h
            src/include/knhv_owner_observation.h
            src/include/knhv_vmx_capability.h)
    knhv_set_artifact_layout(KNHV_EvidenceTool program)
    if(_knhv_toolchain_includes)
        target_include_directories(KNHV_EvidenceTool SYSTEM BEFORE PRIVATE
                                   ${_knhv_toolchain_includes})
    endif()
    target_include_directories(KNHV_EvidenceTool PRIVATE
                               "${CMAKE_CURRENT_SOURCE_DIR}/src/include")
    if(_knhv_user_toolchain_libdirs)
        target_link_directories(KNHV_EvidenceTool PRIVATE
                                ${_knhv_user_toolchain_libdirs})
    endif()
    target_compile_options(KNHV_EvidenceTool PRIVATE
            /W4 /WX /EHsc /GR /GS /permissive- /std:c++17)
    if(MSVC)
        set_property(TARGET KNHV_EvidenceTool PROPERTY
                     MSVC_RUNTIME_LIBRARY
                     "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        set_property(TARGET KNHV_EvidenceTool APPEND_STRING PROPERTY
                     LINK_FLAGS " /DEBUG /INCREMENTAL:NO")
    endif()
    target_link_libraries(KNHV_EvidenceTool PRIVATE bcrypt wintrust)
    if(_knhv_saved_cxx_standard_libraries)
        set(_knhv_evidence_tool_standard_libraries
            "${_knhv_saved_cxx_standard_libraries}")
        separate_arguments(_knhv_evidence_tool_standard_libraries
                           WINDOWS_COMMAND
                           "${_knhv_evidence_tool_standard_libraries}")
        target_link_libraries(KNHV_EvidenceTool PRIVATE
                              ${_knhv_evidence_tool_standard_libraries})
    endif()
    if(KNHV_BUILD_TESTS AND KNHV_WINDOWS_POWERSHELL)
        add_test(NAME KNHV_TargetEvidenceCliTests
            COMMAND "${KNHV_WINDOWS_POWERSHELL}" -NoProfile -NonInteractive
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/target_evidence_cli_test.ps1"
                -Executable "$<TARGET_FILE:KNHV_EvidenceTool>"
                -FixtureDirectory "${CMAKE_CURRENT_BINARY_DIR}/target-evidence-cli-fixtures")
        set_tests_properties(KNHV_TargetEvidenceCliTests PROPERTIES TIMEOUT 60)
    endif()
endif()

# The WHP broker is intentionally capability-only in this build. It resolves
# WHvGetCapability at runtime and keeps partition creation behind a future,
# separately reviewed runner so a compile host cannot start a guest by
# accident.
if(KNHV_BUILD_WHP_BROKER)
    add_executable(KNHV_WHPBroker
            src/broker/whp_broker.cpp
            src/whp/whp_model.cpp)
    knhv_set_artifact_layout(KNHV_WHPBroker program)
    if(_knhv_toolchain_includes)
        target_include_directories(KNHV_WHPBroker SYSTEM BEFORE PRIVATE
                                   ${_knhv_toolchain_includes})
    endif()
    target_include_directories(KNHV_WHPBroker PRIVATE
                               "${CMAKE_CURRENT_SOURCE_DIR}/src/include")
    if(_knhv_user_toolchain_libdirs)
        target_link_directories(KNHV_WHPBroker PRIVATE
                                ${_knhv_user_toolchain_libdirs})
    endif()
    target_compile_options(KNHV_WHPBroker PRIVATE
            /W4 /WX /EHsc /GR /GS /permissive- /std:c++17)
    if(MSVC)
        set_property(TARGET KNHV_WHPBroker PROPERTY
                     MSVC_RUNTIME_LIBRARY
                     "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        set_property(TARGET KNHV_WHPBroker APPEND_STRING PROPERTY
                     LINK_FLAGS " /DEBUG /INCREMENTAL:NO")
    endif()
    if(_knhv_saved_cxx_standard_libraries)
        set(_knhv_whp_broker_standard_libraries
            "${_knhv_saved_cxx_standard_libraries}")
        separate_arguments(_knhv_whp_broker_standard_libraries WINDOWS_COMMAND
                           "${_knhv_whp_broker_standard_libraries}")
        target_link_libraries(KNHV_WHPBroker PRIVATE
                              ${_knhv_whp_broker_standard_libraries})
    endif()
endif()

# benchmarks collect host baselines; candidate runs require native readiness
# they never issue VMX instructions or touch a physical device directly
if(KNHV_BUILD_BENCHMARKS)
    find_package(Git QUIET)
    set(_knhv_bench_generated "${CMAKE_CURRENT_BINARY_DIR}/benchmark-generated")
    set(_knhv_bench_provenance
        "${_knhv_bench_generated}/knhv_benchmark_provenance.h")
    set(_knhv_bench_provenance_script
        "${CMAKE_CURRENT_SOURCE_DIR}/cmake/WriteBenchmarkProvenance.cmake")
    # a normal incremental build must refresh provenance without reconfiguring
    add_custom_target(KNHV_BenchmarkProvenance
        COMMAND "${CMAKE_COMMAND}"
            "-DKNHV_REPO=${CMAKE_CURRENT_SOURCE_DIR}"
            "-DKNHV_HEADER=${_knhv_bench_provenance}"
            "-DKNHV_GIT=${GIT_EXECUTABLE}"
            -P "${_knhv_bench_provenance_script}"
        BYPRODUCTS "${_knhv_bench_provenance}"
        VERBATIM)

    function(knhv_add_benchmark target source_file)
        add_executable(${target}
                benchmarks/${source_file}
                benchmarks/bench_common.cpp
                benchmarks/bench_common.h)
        add_dependencies(${target} KNHV_BenchmarkProvenance)
        knhv_set_artifact_layout(${target} program)
        if(_knhv_toolchain_includes)
            target_include_directories(${target} SYSTEM BEFORE PRIVATE
                                       ${_knhv_toolchain_includes})
        endif()
        target_include_directories(${target} PRIVATE
                                   "${CMAKE_CURRENT_SOURCE_DIR}/src/include"
                                   "${CMAKE_CURRENT_SOURCE_DIR}/benchmarks"
                                   "${_knhv_bench_generated}")
        if(_knhv_user_toolchain_libdirs)
            target_link_directories(${target} PRIVATE
                                    ${_knhv_user_toolchain_libdirs})
        endif()
        target_compile_definitions(${target} PRIVATE
                KNHV_BENCH_CONFIGURATION="$<CONFIG>")
        target_compile_options(${target} PRIVATE
                /W4 /WX /EHsc /GR /GS /permissive- /std:c++17)
        if(MSVC)
            set_property(TARGET ${target} PROPERTY
                         MSVC_RUNTIME_LIBRARY
                         "MultiThreaded$<$<CONFIG:Debug>:Debug>")
            set_property(TARGET ${target} APPEND_STRING PROPERTY
                         LINK_FLAGS " /DEBUG /INCREMENTAL:NO")
        endif()
        target_link_libraries(${target} PRIVATE bcrypt advapi32)
        if(_knhv_saved_cxx_standard_libraries)
            set(_knhv_bench_standard_libraries
                "${_knhv_saved_cxx_standard_libraries}")
            separate_arguments(_knhv_bench_standard_libraries WINDOWS_COMMAND
                               "${_knhv_bench_standard_libraries}")
            target_link_libraries(${target} PRIVATE
                                  ${_knhv_bench_standard_libraries})
        endif()
    endfunction()

    knhv_add_benchmark(KNHV_NativeLikeBench native_like_bench.cpp)
    knhv_add_benchmark(KNHV_VmxExitBench vmexit_bench.cpp)
    knhv_add_benchmark(KNHV_TscQpcBench tsc_qpc_bench.cpp)
    knhv_add_benchmark(KNHV_EptHookBench ept_hook_bench.cpp)
    knhv_add_benchmark(KNHV_DeviceIoBench device_io_bench.cpp)
    if(KNHV_BUILD_TESTS AND KNHV_WINDOWS_POWERSHELL)
        add_test(NAME KNHV_NativeBenchmarkCompareTests
            COMMAND "${KNHV_WINDOWS_POWERSHELL}" -NoProfile -NonInteractive
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/native_benchmark_compare_test.ps1"
                -Executable "$<TARGET_FILE:KNHV_NativeLikeBench>"
                -FixtureDirectory "${CMAKE_CURRENT_BINARY_DIR}/native-benchmark-fixtures")
        set_tests_properties(KNHV_NativeBenchmarkCompareTests PROPERTIES TIMEOUT 60)
        if(GIT_FOUND)
            add_test(NAME KNHV_BenchmarkProvenanceTests
                COMMAND "${KNHV_WINDOWS_POWERSHELL}" -NoProfile -NonInteractive
                    -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/benchmark_provenance_test.ps1"
                    -CMakeExecutable "${CMAKE_COMMAND}"
                    -GitExecutable "${GIT_EXECUTABLE}"
                    -GeneratorScript "${_knhv_bench_provenance_script}"
                    -FixtureDirectory "${CMAKE_CURRENT_BINARY_DIR}/benchmark-provenance-fixtures")
            set_tests_properties(KNHV_BenchmarkProvenanceTests PROPERTIES TIMEOUT 60)
        endif()
    endif()
endif()

# Preflight is a read-only user-mode executable. It reports unknown privileged
# state instead of attempting to provision VMX, change boot policy, or load a
# driver.
if(KNHV_BUILD_PREFLIGHT)
    add_executable(KNHV_Preflight
            preflight/preflight_main.cpp
            preflight/preflight_common.cpp
            preflight/preflight.h
            src/provider/owner_observation.cpp
            src/include/knhv_owner_observation.h)
    knhv_set_artifact_layout(KNHV_Preflight program)
    if(_knhv_toolchain_includes)
        target_include_directories(KNHV_Preflight SYSTEM BEFORE PRIVATE
                                   ${_knhv_toolchain_includes})
    endif()
    target_include_directories(KNHV_Preflight PRIVATE
                               "${CMAKE_CURRENT_SOURCE_DIR}/src/include"
                               "${CMAKE_CURRENT_SOURCE_DIR}/preflight")
    if(_knhv_user_toolchain_libdirs)
        target_link_directories(KNHV_Preflight PRIVATE
                                ${_knhv_user_toolchain_libdirs})
    endif()
    target_compile_options(KNHV_Preflight PRIVATE
            /W4 /WX /EHsc /GR /GS /permissive- /std:c++17)
    if(MSVC)
        set_property(TARGET KNHV_Preflight PROPERTY
                     MSVC_RUNTIME_LIBRARY
                     "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        set_property(TARGET KNHV_Preflight APPEND_STRING PROPERTY
                     LINK_FLAGS " /DEBUG /INCREMENTAL:NO")
    endif()
    target_link_libraries(KNHV_Preflight PRIVATE advapi32)
    if(_knhv_saved_cxx_standard_libraries)
        set(_knhv_preflight_standard_libraries
            "${_knhv_saved_cxx_standard_libraries}")
        separate_arguments(_knhv_preflight_standard_libraries WINDOWS_COMMAND
                           "${_knhv_preflight_standard_libraries}")
        target_link_libraries(KNHV_Preflight PRIVATE
                              ${_knhv_preflight_standard_libraries})
    endif()
endif()

# The CPU matrix is a separate read-only artifact so a target machine can
# collect per-processor CPUID evidence without invoking the broader preflight
# checks or touching the driver service.
if(KNHV_BUILD_CPU_MATRIX)
    add_executable(KNHV_CpuMatrix
            preflight/cpu_matrix_probe.cpp
            preflight/cpu_matrix_topology.h
            src/vmx/cpu_matrix_model.cpp
            src/include/knhv_cpu_matrix.h)
    knhv_set_artifact_layout(KNHV_CpuMatrix program)
    if(_knhv_toolchain_includes)
        target_include_directories(KNHV_CpuMatrix SYSTEM BEFORE PRIVATE
                                   ${_knhv_toolchain_includes})
    endif()
    target_include_directories(KNHV_CpuMatrix PRIVATE
                               "${CMAKE_CURRENT_SOURCE_DIR}/src/include")
    if(_knhv_user_toolchain_libdirs)
        target_link_directories(KNHV_CpuMatrix PRIVATE
                                ${_knhv_user_toolchain_libdirs})
    endif()
    target_compile_options(KNHV_CpuMatrix PRIVATE
            /W4 /WX /EHsc /GR /GS /permissive- /std:c++17)
    if(MSVC)
        set_property(TARGET KNHV_CpuMatrix PROPERTY
                     MSVC_RUNTIME_LIBRARY
                     "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        set_property(TARGET KNHV_CpuMatrix APPEND_STRING PROPERTY
                     LINK_FLAGS " /DEBUG /INCREMENTAL:NO")
    endif()
    if(_knhv_saved_cxx_standard_libraries)
        set(_knhv_cpu_matrix_standard_libraries
            "${_knhv_saved_cxx_standard_libraries}")
        separate_arguments(_knhv_cpu_matrix_standard_libraries WINDOWS_COMMAND
                           "${_knhv_cpu_matrix_standard_libraries}")
        target_link_libraries(KNHV_CpuMatrix PRIVATE
                              ${_knhv_cpu_matrix_standard_libraries})
    endif()
endif()
