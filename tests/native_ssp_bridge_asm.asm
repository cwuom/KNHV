KNHV_ASM_NO_RUNTIME_EXTERNS equ 1
include vmx_asm.inc
include native_root_nmi.inc

; RBP is fixture-only memory; substitutions preserve the production clobbers
NATIVE_SSP_READ_CURRENT macro value, invalid
    local currentReady
    inc qword ptr [rbp + 08h]
    mov value, [rbp + 08h]
    cmp [rbp + 10h], value
    je invalid
    mov value, [rbp]
    mov rcx, [rbp + 08h]
    cmp rcx, [rbp + 1F8h]
    jne currentReady
    xor value, 1000h
currentReady:
endm
NATIVE_SSP_READ_FIELD macro field, value, invalid
    local found, search
    inc qword ptr [rbp + 18h]
    mov qword ptr [rbp + 60h], field
    cmp qword ptr [rbp + 20h], field
    je invalid
    xor ecx, ecx
search:
    cmp dword ptr [rbp + rcx + 80h], field
    je found
    add ecx, 10h
    cmp ecx, 100h
    jb search
    jmp invalid
found:
    mov value, [rbp + rcx + 88h]
    mov [rbp + 68h], value
endm
NATIVE_SSP_CLEAR macro control, flags
    inc qword ptr [rbp + 28h]
    mov flags, [rbp + 30h]
endm
include native_ssp_bridge.inc

.code
PUBLIC HvTestSspBridgeAction
HvTestSspBridgeAction proc frame
    push rbp
    .pushreg rbp
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov r12, rcx
    mov rbp, rdx
    mov r14, r9
    mov r15, [r12 + 20h]
    cmp qword ptr [rbp + 78h], 0
    je @F
    mov r15, [rbp + 78h]
@@:
    mov [rbp + 38h], rsp
    cmp r8, 0
    jne actionConfirm
    cmp qword ptr [rbp + 70h], 1
    je @F
    mov [r12 + 50h], rsp
@@:
    NATIVE_SSP_ARM_COMMIT r12, r15, r14, cancelled
    jmp succeeded
actionConfirm:
    cmp r8, 1
    jne actionClear
    cmp qword ptr [rbp + 70h], 2
    je @F
    mov [r12 + 58h], rsp
@@:
    NATIVE_SSP_CONFIRM_EXIT r12, r15, r14, lateFailed, invalid
    jmp succeeded
actionClear:
    NATIVE_SSP_CLEAR_CURRENT r12, r15, r14, invalid
succeeded:
    mov eax, 1
    jmp actionReturn
cancelled:
    mov eax, 2
    jmp actionReturn
lateFailed:
    mov eax, 3
    jmp actionReturn
invalid:
    xor eax, eax
actionReturn:
    mov [rbp + 40h], rsp
    mov [rbp + 48h], r12
    mov [rbp + 50h], r14
    mov [rbp + 58h], r15
    add rsp, 20h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret
HvTestSspBridgeAction endp

PUBLIC HvTestSspBridgeNmi
HvTestSspBridgeNmi proc frame
    push rbp
    .pushreg rbp
    push rbx
    .pushreg rbx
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
    sub rsp, 8
    .allocstack 8
    .endprolog
    mov rax, rcx
    mov r13, rdx
    mov rbp, r8
    mov [rbp + 38h], rsp
    mov rcx, 1111h
    mov rdx, 2222h
    mov rbx, 3333h
    mov rsi, 4444h
    mov rdi, 5555h
    mov r8, 6666h
    mov r9, 7777h
    mov r10, 8888h
    mov r11, 9999h
    mov r12, 0AAAAh
    mov r14, 0BBBBh
    mov r15, 0CCCCh
    NATIVE_SAVE_ROOT_NMI_GPRS
    sub rsp, 10h
    NATIVE_OBSERVE_SSP_BRIDGE_NMI nmiNormal, nmiHandled, nmiInvalid, testCommit, testEarly, testEarlyEnd, testHost, testHostEnd, testCancelPre, testCancelEarly
nmiNormal:
    mov qword ptr [rbp + 78h], 1
    jmp nmiReturn
nmiHandled:
    mov qword ptr [rbp + 78h], 2
    jmp nmiReturn
nmiInvalid:
    mov qword ptr [rbp + 78h], 0
nmiReturn:
    mov [rbp + 48h], rax
    mov [rbp + 50h], r13
    mov qword ptr [rbp + 70h], 0
    cmp rbx, 3333h
    jne @F
    cmp rsi, 4444h
    jne @F
    cmp rdi, 5555h
    jne @F
    cmp r12, 0AAAAh
    jne @F
    cmp r14, 0BBBBh
    jne @F
    cmp r15, 0CCCCh
    jne @F
    mov qword ptr [rbp + 70h], 1
@@:
    add rsp, 10h
    NATIVE_RESTORE_ROOT_NMI_GPRS
    mov [rbp + 180h], rax
    mov [rbp + 188h], rcx
    mov [rbp + 190h], rdx
    mov [rbp + 198h], rbx
    mov [rbp + 1A0h], rbp
    mov [rbp + 1A8h], rsi
    mov [rbp + 1B0h], rdi
    mov [rbp + 1B8h], r8
    mov [rbp + 1C0h], r9
    mov [rbp + 1C8h], r10
    mov [rbp + 1D0h], r11
    mov [rbp + 1D8h], r12
    mov [rbp + 1E0h], r13
    mov [rbp + 1E8h], r14
    mov [rbp + 1F0h], r15
    mov [rbp + 40h], rsp
    mov eax, [rbp + 78h]
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    pop rbp
    ret
HvTestSspBridgeNmi endp

PUBLIC HvTestSspBridgeRanges
HvTestSspBridgeRanges proc
    lea rax, testCommit
    mov [rcx], rax
    lea rax, testEarly
    mov [rcx + 8], rax
    lea rax, testEarlyEnd
    mov [rcx + 10h], rax
    lea rax, testHost
    mov [rcx + 18h], rax
    lea rax, testHostEnd
    mov [rcx + 20h], rax
    lea rax, testCancelPre
    mov [rcx + 28h], rax
    lea rax, testCancelEarly
    mov [rcx + 30h], rax
    ret
testCommit::
    nop
    nop
testEarly::
    nop
    nop
testEarlyEnd::
    nop
testHost::
    nop
    nop
testHostEnd::
    nop
testCancelPre::
    nop
testCancelEarly::
    ret
HvTestSspBridgeRanges endp
end
