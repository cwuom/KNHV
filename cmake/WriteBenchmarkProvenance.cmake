cmake_minimum_required(VERSION 3.18)

set(commit "unknown")
set(source_dirty "unknown")

# avoid attributing an exported source tree to an enclosing repository
if(KNHV_GIT AND EXISTS "${KNHV_REPO}/.git")
    execute_process(
        COMMAND "${KNHV_GIT}" -C "${KNHV_REPO}" rev-parse --verify HEAD
        RESULT_VARIABLE head_result
        OUTPUT_VARIABLE head
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET)
    string(LENGTH "${head}" head_length)
    if(head_result STREQUAL "0" AND head MATCHES "^[0-9a-f]+$" AND
       (head_length EQUAL 40 OR head_length EQUAL 64))
        set(commit "${head}")
        execute_process(
            COMMAND "${KNHV_GIT}" --no-optional-locks -C "${KNHV_REPO}"
                    status --porcelain=v1 --untracked-files=all
            RESULT_VARIABLE status_result
            OUTPUT_VARIABLE status
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET)
        if(status_result STREQUAL "0")
            if(status STREQUAL "")
                set(source_dirty "false")
            else()
                set(source_dirty "true")
            endif()
        endif()
    endif()
endif()

file(CONFIGURE OUTPUT "${KNHV_HEADER}" CONTENT [=[
#pragma once
#define KNHV_BENCH_GIT "@commit@"
#define KNHV_BENCH_SOURCE_DIRTY "@source_dirty@"
]=] @ONLY NEWLINE_STYLE LF)
