foreach(argument IN ITEMS --unexpected-boundary --unexpected-ddi)
    execute_process(COMMAND "${PROGRAM}" "${argument}"
        RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
    if(NOT result EQUAL 97 OR
       NOT error MATCHES "unexpected hardware or untested execution boundary")
        message(FATAL_ERROR "${argument}: ${result}\n${output}${error}")
    endif()
endforeach()
