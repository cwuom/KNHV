include native_call.inc
include native_far_call.inc
.errnz NATIVE_CALL_STACK_BYTES - NATIVE_FAR_BODY_BYTES
.code
PUBLIC HvTestNativeCallUnwind
PUBLIC HvTestNativeCallUnwindBody
PUBLIC HvTestNativeCallUnwindContinuation
PUBLIC HvTestNativeCallUnwindEpilog
PUBLIC HvTestNativeCallUnwindReturn
PUBLIC HvTestNativeCallUnwindFarReturn

HvTestNativeCallUnwind proc frame
    NATIVE_FAR_OUTER_PROLOG unwindAllocated, unwindFlags
    NATIVE_FAR_ENTER HvTestNativeCallUnwindBody
HvTestNativeCallUnwindFarReturn::
    xor rax, rax
HvTestNativeCallUnwindEpilog::
    NATIVE_FAR_OUTER_EPILOG HvTestNativeCallUnwindReturn
HvTestNativeCallUnwind endp

HvTestNativeCallFarBody proc frame
    NATIVE_FAR_BODY_PROLOG HvTestNativeCallUnwindBody
    nop
HvTestNativeCallUnwindContinuation::
    db 048h, 0CBh
HvTestNativeCallFarBody endp

PUBLIC HvTestNativeCallLayout
HvTestNativeCallLayout proc
    mov r10, r8
    mov r11, rcx
    mov ecx, edx
    NATIVE_CALL_DERIVE_AREAS invalidLayout, ecx
    mov [r10 + 00h], r8
    mov [r10 + 08h], r9
    lea rax, [r11 + NATIVE_CALL_STACK_BYTES]
    mov [r10 + 10h], rax
    lea rax, [r11 + NATIVE_CALL_MAPPED_BYTES]
    mov [r10 + 18h], rax
    lea rax, [r11 + NATIVE_CALL_USED_END]
    mov [r10 + 20h], rax
    NATIVE_CALL_SPILL_FROM_FRAME rax, r8
    mov [r10 + 28h], rax
    lea rax, [r11 + NATIVE_CALL_RETURN_RSP_OFFSET]
    mov [r10 + 30h], rax
    mov eax, 1
    ret
invalidLayout:
    xor eax, eax
    mov [r10 + 00h], rax
    mov [r10 + 08h], rax
    mov [r10 + 10h], rax
    mov [r10 + 18h], rax
    mov [r10 + 20h], rax
    mov [r10 + 28h], rax
    mov [r10 + 30h], rax
    ret
HvTestNativeCallLayout endp

PUBLIC HvTestNativeCallOwnedWrites
HvTestNativeCallOwnedWrites proc frame
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    .endprolog
    mov r10, r8
    mov r11, rcx
    mov r14, [rdx + 00h]
    mov r12, [rdx + 08h]
    mov r15, [rdx + 10h]
    mov r13, [rdx + 18h]
    NATIVE_CALL_SET_AREAS
    NATIVE_CALL_WRITE_IRET
    mov ecx, NATIVE_CALL_SPILL_BYTES / 8
    mov rax, 0123456789ABCDEF0h
fillOwnedSpill:
    mov [r9 + rcx * 8 - 8], rax
    dec ecx
    jnz fillOwnedSpill
    mov [r10 + 00h], r8
    NATIVE_CALL_SPILL_FROM_FRAME rax, r8
    mov [r10 + 08h], rax
    mov rax, [r8 + 18h]
    mov [r10 + 10h], rax
    pop r15
    pop r14
    pop r13
    pop r12
    ret
HvTestNativeCallOwnedWrites endp
end
