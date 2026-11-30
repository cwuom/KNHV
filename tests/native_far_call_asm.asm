include native_far_call.inc

.code
TEST_OUTER macro name, body, allocPc, flagsPc, continuePc, addPc, retPc
public allocPc, flagsPc, continuePc, addPc, retPc
name proc frame
    mov qword ptr [rcx], rsp
    mov rax, qword ptr [rsp]
    mov qword ptr [rcx + 20h], rax
    NATIVE_FAR_OUTER_PROLOG allocPc, flagsPc
    mov qword ptr [rcx + 8], rsp
    mov r10, 0A1B2C3D4E5F60718h
    mov qword ptr [rsp + 18h], r10
    mov r10, 0192837465A6B7C8Dh
    mov qword ptr [rsp + 1E8h], r10
    NATIVE_FAR_ENTER body
continuePc::
    mov qword ptr [rcx + 18h], rsp
    mov r10, qword ptr [rsp + 18h]
    mov qword ptr [rcx + 68h], r10
    mov r10, qword ptr [rsp + 1E8h]
    mov qword ptr [rcx + 70h], r10
    mov eax, 1
addPc::
    NATIVE_FAR_OUTER_EPILOG retPc
name endp
endm

TEST_OUTER HvTestNativeFarRetfq, HvTestNativeFarRetEntry, HvTestNativeFarRetAlloc, HvTestNativeFarRetFlags, HvTestNativeFarRetContinue, HvTestNativeFarRetAdd, HvTestNativeFarRetReturn
TEST_OUTER HvTestNativeFarIretq, HvTestNativeFarIretEntry, HvTestNativeFarIretAlloc, HvTestNativeFarIretFlags, HvTestNativeFarIretContinue, HvTestNativeFarIretAdd, HvTestNativeFarIretReturn

COPY_WORD macro stackOffset, resultOffset
    mov rax, qword ptr [rsp + stackOffset]
    mov qword ptr [rcx + resultOffset], rax
endm

TEST_BODY macro name, entryPc, returnPc, path
public entryPc, returnPc
name proc frame
    NATIVE_FAR_BODY_PROLOG entryPc
    mov qword ptr [rcx + 10h], rsp
    COPY_WORD 0, 28h
    COPY_WORD 8, 30h
    COPY_WORD 10h, 38h
    COPY_WORD 18h, 40h
    COPY_WORD 20h, 48h
    mov qword ptr [rcx + 50h], rdx
    mov qword ptr [rcx + 58h], r8
    mov qword ptr [rcx + 60h], r9
    mov qword ptr [rcx + 78h], path
    lahf
    seto al
    movzx r10d, ax
    mov qword ptr [rcx + 80h], r10
returnPc::
    if path eq 1
        db 048h, 0CBh
    else
        iretq
    endif
name endp
endm

TEST_BODY HvTestNativeFarRetBody, HvTestNativeFarRetEntry, HvTestNativeFarRetBodyReturn, 1
TEST_BODY HvTestNativeFarIretBody, HvTestNativeFarIretEntry, HvTestNativeFarIretBodyReturn, 2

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

HvTestNativeFarAbi proc frame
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
    mov qword ptr [rsp + 0C8h], rdx
    mov ebx, 1111h
    mov ebp, 2222h
    mov esi, 3333h
    mov edi, 4444h
    mov r12d, 5555h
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
    mov edx, 22h
    mov r8d, 88h
    mov r9d, 99h
    cmp qword ptr [rsp + 0C8h], 0
    jne abiIret
    call HvTestNativeFarRetfq
    jmp abiCheck
abiIret:
    call HvTestNativeFarIretq
abiCheck:
    cmp rax, 1
    jne abiInvalid
    cmp rbx, 1111h
    jne abiInvalid
    cmp rbp, 2222h
    jne abiInvalid
    cmp rsi, 3333h
    jne abiInvalid
    cmp rdi, 4444h
    jne abiInvalid
    cmp r12, 5555h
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
    mov eax, 1
    jmp abiRestore
abiInvalid:
    mov eax, 0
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
HvTestNativeFarAbi endp
end
