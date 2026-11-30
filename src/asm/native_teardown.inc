NATIVE_DISPATCH_TEARDOWN_MARKER macro invalid, proceed, defer
    cmp rax, 1
    je proceed
    cmp rax, 2
    je defer
    jmp invalid
endm

NATIVE_RESTORE_DEFERRED_STACK macro
    mov rsp, rbx
endm
