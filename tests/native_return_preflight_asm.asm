include native_return_preflight.inc
include native_far_call.inc

.code
IFDEF KNHV_PREFLIGHT_PRODUCTION
IFNDEF KNHV_NATIVE_HOST_MEMORY
KNHV_NATIVE_HOST_MEMORY equ 1
ENDIF
public productionAllocated, productionFlags, productionFarReturn, productionFarEntry
IF KNHV_NATIVE_HOST_MEMORY
public productionInstruction, productionContinuation, productionRejected, productionPrepared
ENDIF
HvReturnPreflightProduction proc frame
    db 0F3h, 00Fh, 01Eh, 0FAh
IF KNHV_NATIVE_HOST_MEMORY
    NATIVE_RETURN_PREFLIGHT productionInstruction, productionContinuation, productionRejected
    jmp productionPrepared
productionRejected::
    mov eax, 0
    ret
productionPrepared::
ENDIF
    NATIVE_FAR_OUTER_PROLOG productionAllocated, productionFlags
    NATIVE_FAR_ENTER productionFarEntry
productionFarReturn::
    NATIVE_FAR_OUTER_EPILOG productionReturn
HvReturnPreflightProduction endp
HvReturnPreflightProductionBody proc frame
    NATIVE_FAR_BODY_PROLOG productionFarEntry
    db 048h, 0CBh
HvReturnPreflightProductionBody endp
ELSE

; the substitute backends log to the caller-owned model, never to RSP
TEST_PREFLIGHT_INVOKE macro
    mov qword ptr [r12 + 68h], rcx
    mov qword ptr [r12 + 70h], rdx
    mov qword ptr [r12 + 78h], r8
    mov qword ptr [r12 + 80h], r9
    mov rax, qword ptr [r12 + 28h]
    lea rax, [rax + 1]
    mov qword ptr [r12 + 28h], rax
    mov rax, qword ptr [r12 + 38h]
    lea rax, [rax + 1]
    mov qword ptr [r12 + 38h], rax
    mov r10, qword ptr [r12 + 8]
    mov r11, qword ptr [r12 + 10h]
    mov r8, qword ptr [r12 + 18h]
    mov r9, qword ptr [r12 + 20h]
    mov rax, qword ptr [r12]
endm

; MOV and LEA preserve flags just as the real INVLPG does
TEST_PREFLIGHT_INVALIDATE macro address
    mov rdx, qword ptr [r12 + 30h]
    lea rax, address
    mov qword ptr [r12 + rdx * 8 + 0C0h], rax
    lea rdx, [rdx + 1]
    mov qword ptr [r12 + 30h], rdx
    mov rax, qword ptr [r12 + 38h]
    lea rax, [rax + 1]
    mov qword ptr [r12 + 38h], rax
    mov eax, 1
endm

public HvTestPreflightInstruction, HvTestPreflightContinuation
public HvTestPreflightRejected, HvTestPreflightPrepared
public HvTestPreflightFirstStore, HvTestPreflightTimestampDone
public HvTestPreflightAllocated, HvTestPreflightFlags
public HvTestPreflightFarReturn, HvTestPreflightFarEntry

HvTestPreflightTarget proc frame
    .endprolog
    db 0F3h, 00Fh, 01Eh, 0FAh
    mov qword ptr [r12 + 58h], rsp
    NATIVE_RETURN_PREFLIGHT HvTestPreflightInstruction, HvTestPreflightContinuation, HvTestPreflightRejected, TEST_PREFLIGHT_INVOKE, TEST_PREFLIGHT_INVALIDATE
    jmp HvTestPreflightPrepared
HvTestPreflightRejected::
    mov qword ptr [r12 + 50h], 1
    mov qword ptr [r12 + 60h], rsp
    mov eax, 0
    ret
HvTestPreflightPrepared::
    mov qword ptr [r12 + 88h], rcx
    mov qword ptr [r12 + 90h], rdx
    mov qword ptr [r12 + 98h], r8
    mov qword ptr [r12 + 0A0h], r9
    lahf
    seto al
    movzx eax, ax
    mov qword ptr [r12 + 0B8h], rax
    mov rax, qword ptr [r12 + 38h]
    jmp HvTestPreflightFirstStore
HvTestPreflightTarget endp

; a tail transfer keeps the original near return and the prefix stack intact
HvTestPreflightFarOuter proc frame
HvTestPreflightFirstStore::
    ; this fixture-only timestamp is the first real stack write
    push rax
    .allocstack 8
HvTestPreflightTimestampDone::
    mov rax, qword ptr [rsp]
    mov qword ptr [r12 + 40h], rax
    NATIVE_FAR_OUTER_PROLOG HvTestPreflightAllocated, HvTestPreflightFlags
    NATIVE_FAR_ENTER HvTestPreflightFarEntry
HvTestPreflightFarReturn::
    lea r10, [rsp + 1F8h]
    mov qword ptr [r12 + 60h], r10
    mov eax, 1
    add rsp, 1F8h
    ret
HvTestPreflightFarOuter endp

HvTestPreflightFarBody proc frame
    NATIVE_FAR_BODY_PROLOG HvTestPreflightFarEntry
    mov rax, qword ptr [r12 + 48h]
    lea rax, [rax + 1]
    mov qword ptr [r12 + 48h], rax
    db 048h, 0CBh
HvTestPreflightFarBody endp

SAVE_VECTOR macro number, slot
    movdqu xmmword ptr [rsp + slot], xmm&number
    .savexmm128 xmm&number, slot
endm
CHECK_VECTOR macro number, invalid
    pcmpeqd xmm0, xmm0
    pcmpeqd xmm0, xmm&number
    pmovmskb r10d, xmm0
    cmp r10d, 0FFFFh
    jne invalid
endm
RESTORE_VECTOR macro number, slot
    movdqu xmm&number, xmmword ptr [rsp + slot]
endm

HvTestReturnPreflight proc frame
    push rbx
    .pushreg rbx
    push rbp
    .pushreg rbp
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    sub rsp, 0D8h
    .allocstack 0D8h
    SAVE_VECTOR 6, 20h
    SAVE_VECTOR 7, 30h
    SAVE_VECTOR 8, 40h
    SAVE_VECTOR 9, 50h
    SAVE_VECTOR 10, 60h
    SAVE_VECTOR 11, 70h
    SAVE_VECTOR 12, 80h
    SAVE_VECTOR 13, 90h
    SAVE_VECTOR 14, 0A0h
    SAVE_VECTOR 15, 0B0h
    .endprolog
    mov qword ptr [rsp + 0C0h], rcx
    mov r12, rcx
    mov ebx, 1111h
    mov ebp, 2222h
    mov esi, 3333h
    mov edi, 4444h
    mov r13d, 6666h
    mov r14d, 7777h
    mov r15d, 8888h
    pcmpeqd xmm6, xmm6
    movdqa xmm7, xmm6
    movdqa xmm8, xmm6
    movdqa xmm9, xmm6
    movdqa xmm10, xmm6
    movdqa xmm11, xmm6
    movdqa xmm12, xmm6
    movdqa xmm13, xmm6
    movdqa xmm14, xmm6
    movdqa xmm15, xmm6
    mov ecx, 13371337h
    mov edx, 0DEADBEEFh
    mov r8d, 0
    mov r9d, 0
    call HvTestPreflightTarget
    mov r11, qword ptr [rsp + 0C0h]
    mov qword ptr [r11 + 0A8h], rax
    mov qword ptr [r11 + 0B0h], 1
    cmp r12, r11
    jne abiInvalid
    cmp rbx, 1111h
    jne abiInvalid
    cmp rbp, 2222h
    jne abiInvalid
    cmp rsi, 3333h
    jne abiInvalid
    cmp rdi, 4444h
    jne abiInvalid
    cmp r13, 6666h
    jne abiInvalid
    cmp r14, 7777h
    jne abiInvalid
    cmp r15, 8888h
    jne abiInvalid
    CHECK_VECTOR 6, abiInvalid
    CHECK_VECTOR 7, abiInvalid
    CHECK_VECTOR 8, abiInvalid
    CHECK_VECTOR 9, abiInvalid
    CHECK_VECTOR 10, abiInvalid
    CHECK_VECTOR 11, abiInvalid
    CHECK_VECTOR 12, abiInvalid
    CHECK_VECTOR 13, abiInvalid
    CHECK_VECTOR 14, abiInvalid
    CHECK_VECTOR 15, abiInvalid
    jmp abiRestore
abiInvalid:
    mov qword ptr [r11 + 0B0h], 0
abiRestore:
    RESTORE_VECTOR 6, 20h
    RESTORE_VECTOR 7, 30h
    RESTORE_VECTOR 8, 40h
    RESTORE_VECTOR 9, 50h
    RESTORE_VECTOR 10, 60h
    RESTORE_VECTOR 11, 70h
    RESTORE_VECTOR 12, 80h
    RESTORE_VECTOR 13, 90h
    RESTORE_VECTOR 14, 0A0h
    RESTORE_VECTOR 15, 0B0h
    mov rax, qword ptr [r11 + 0A8h]
    add rsp, 0D8h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
HvTestReturnPreflight endp
ENDIF
end
