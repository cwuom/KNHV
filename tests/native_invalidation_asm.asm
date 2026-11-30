KNHV_NATIVE_INVEPT_INSTRUCTION macro
    mov [r9], rcx
    mov rax, [rdx]
    mov [r9 + 8], rax
    mov rax, [rdx + 8]
    mov [r9 + 16], rax
    pushfq
    pop r10
    and r10, not 41h
    or r10, r8
    push r10
    popfq
endm
include native_invalidation.inc

.code
PUBLIC HvTestInveptChecked
HvTestInveptChecked proc
    NATIVE_INVEPT_CHECKED
    ret
HvTestInveptChecked endp
END
