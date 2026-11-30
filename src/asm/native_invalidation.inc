ifndef KNHV_NATIVE_INVEPT_INSTRUCTION
KNHV_NATIVE_INVEPT_INSTRUCTION macro
    invept rcx, oword ptr [rdx]
endm
endif

NATIVE_INVEPT_CHECKED macro
    KNHV_NATIVE_INVEPT_INSTRUCTION
    setc r8b
    setz r9b
    movzx eax, r8b
    movzx edx, r9b
    shl edx, 6
    or eax, edx
endm
