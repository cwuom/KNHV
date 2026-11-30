extern HvRootReadMsrInstruction:proc
extern HvRootReadMsrFailure:proc
extern HvRootWriteTscAuxInstruction:proc
extern HvRootWriteTscAuxFailure:proc

NATIVE_RECOVER_ROOT_MSR macro faultTarget, failureTarget, rejected, recovered
    local unrecognized
    ; only a whitelisted instruction may convert GP0 into a failed root access
    ; the hardware frame begins with error, RIP, CS, RFLAGS, old RSP and SS
    push rax
    cmp qword ptr [rsp + 08h], 0
    jne unrecognized
    test byte ptr [rsp + 18h], 3
    jnz unrecognized
    lea rax, faultTarget
    cmp qword ptr [rsp + 10h], rax
    jne unrecognized
    lea rax, failureTarget
    mov qword ptr [rsp + 10h], rax
    pop rax
    jmp recovered
unrecognized:
    pop rax
    jmp rejected
endm

NATIVE_RECOVER_ROOT_RDMSR macro rejected, recovered
    NATIVE_RECOVER_ROOT_MSR HvRootReadMsrInstruction, HvRootReadMsrFailure, rejected, recovered
endm

NATIVE_RECOVER_ROOT_TSC_AUX macro rejected, recovered
    NATIVE_RECOVER_ROOT_MSR HvRootWriteTscAuxInstruction, HvRootWriteTscAuxFailure, rejected, recovered
endm
