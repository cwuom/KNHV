NATIVE_CALL_STACK_BYTES equ 200h
NATIVE_CALL_FRAME_OFFSET equ 20h
NATIVE_CALL_IRET_BYTES equ 28h
NATIVE_CALL_SPILL_OFFSET equ 48h
NATIVE_CALL_SPILL_BYTES equ 100h
NATIVE_CALL_USED_END equ 148h
NATIVE_CALL_MAPPED_BYTES equ 208h
.errnz NATIVE_CALL_FRAME_OFFSET + NATIVE_CALL_IRET_BYTES - NATIVE_CALL_SPILL_OFFSET
.errnz NATIVE_CALL_SPILL_OFFSET + NATIVE_CALL_SPILL_BYTES - NATIVE_CALL_USED_END
.errnz NATIVE_CALL_MAPPED_BYTES - NATIVE_CALL_STACK_BYTES - 8

NATIVE_CALL_PROLOG macro
    sub rsp, NATIVE_CALL_STACK_BYTES
    .allocstack NATIVE_CALL_STACK_BYTES
    .endprolog
endm

NATIVE_CALL_EPILOG macro returnLabel
    add rsp, NATIVE_CALL_STACK_BYTES
returnLabel::
    ret
endm

NATIVE_CALL_CANONICAL_UPPER macro invalid, address, bits
    local la48, compareAddress
    mov rax, address
    test rax, rax
    jns invalid
    mov rdx, rax
    cmp bits, 48
    je la48
    cmp bits, 57
    jne invalid
    shl rdx, 7
    sar rdx, 7
    jmp compareAddress
la48:
    shl rdx, 10h
    sar rdx, 10h
compareAddress:
    cmp rdx, rax
    jne invalid
endm

NATIVE_CALL_SET_AREAS macro
    lea r8, [r11 + NATIVE_CALL_FRAME_OFFSET]
    lea r9, [r11 + NATIVE_CALL_SPILL_OFFSET]
endm

; R11 is the fixed call stack base; invalid outputs never expose a partial layout
NATIVE_CALL_DERIVE_AREAS macro invalid, bits
    xor r8d, r8d
    xor r9d, r9d
    mov eax, r11d
    and eax, 0Fh
    cmp eax, 8
    jne invalid
    NATIVE_CALL_CANONICAL_UPPER invalid, r11, bits
    mov rax, r11
    add rax, NATIVE_CALL_MAPPED_BYTES
    jc invalid
    NATIVE_CALL_CANONICAL_UPPER invalid, rax, bits
    NATIVE_CALL_SET_AREAS
endm

; keep both the return frame and saved registers above the final downward-growing stack
NATIVE_CALL_WRITE_IRET macro
    mov [r8 + 00h], r14
    mov [r8 + 08h], r12
    mov [r8 + 10h], r15
    mov [r8 + 18h], r11
    mov [r8 + 20h], r13
endm

NATIVE_CALL_SPILL_FROM_FRAME macro target, frame
    lea target, [frame + NATIVE_CALL_IRET_BYTES]
endm
