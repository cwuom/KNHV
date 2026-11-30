KNHV_ASM_NO_RUNTIME_EXTERNS equ 1
include vmx_asm.inc
include native_xstate_transfer.inc

MODEL_MODE equ 0
MODEL_XSAVES equ 8
MODEL_FIXED_XSS equ 10h
MODEL_XCR0 equ 18h
MODEL_XSS equ 20h
MODEL_ERRORS equ 28h
MODEL_EVENT_COUNT equ 30h
MODEL_NATIVE equ 38h
MODEL_FIXED_USER equ 40h
MODEL_CET_S equ 48h
MODEL_LIVE_SSP equ 60h
MODEL_CET_U equ 68h
MODEL_LIVE equ 80h
MODEL_ROOT_XCR0 equ 280h
MODEL_ROOT_XSS equ 288h
MODEL_R8 equ 290h
MODEL_R9 equ 298h
MODEL_R10 equ 2A0h
MODEL_EVENTS equ 300h
; this is a fixture payload offset, not a hardware component12 offset
MODEL_CET_S_IMAGE equ 220h
; this is a fixture payload offset, not a hardware component11 offset
MODEL_CET_U_IMAGE equ 240h

; record bounded events without calls or changes to live restore pointers
XSTATE_RECORD macro kind
    local overflow, done
    mov rdi, [rbx + MODEL_EVENT_COUNT]
    cmp rdi, 32
    jae overflow
    shl rdi, 5
    mov qword ptr [rbx + rdi + MODEL_EVENTS], kind
    mov [rbx + rdi + MODEL_EVENTS + 8], r11
    mov rsi, [rbx + MODEL_XCR0]
    mov [rbx + rdi + MODEL_EVENTS + 10h], rsi
    mov rsi, [rbx + MODEL_XSS]
    mov [rbx + rdi + MODEL_EVENTS + 18h], rsi
    inc qword ptr [rbx + MODEL_EVENT_COUNT]
    jmp done
overflow:
    inc qword ptr [rbx + MODEL_ERRORS]
done:
endm

XSTATE_JOIN_HALVES macro
    mov r11d, edx
    shl r11, 20h
    mov esi, eax
    or r11, rsi
endm

XS_GET_XCR macro
    local validIndex
    test ecx, ecx
    jz validIndex
    inc qword ptr [rbx + MODEL_ERRORS]
validIndex:
    mov r11, [rbx + MODEL_XCR0]
    XSTATE_RECORD 1
    mov eax, r11d
    shr r11, 20h
    mov edx, r11d
endm

XS_SET_XCR macro
    local validIndex
    test ecx, ecx
    jz validIndex
    inc qword ptr [rbx + MODEL_ERRORS]
validIndex:
    XSTATE_JOIN_HALVES
    XSTATE_RECORD 2
    mov [rbx + MODEL_XCR0], r11
endm

XS_READ_MSR macro
    local validIndex
    cmp ecx, MSR_IA32_XSS
    je validIndex
    inc qword ptr [rbx + MODEL_ERRORS]
validIndex:
    mov r11, [rbx + MODEL_XSS]
    XSTATE_RECORD 3
    mov eax, r11d
    shr r11, 20h
    mov edx, r11d
endm

XS_WRITE_MSR macro
    local validIndex
    cmp ecx, MSR_IA32_XSS
    je validIndex
    inc qword ptr [rbx + MODEL_ERRORS]
validIndex:
    XSTATE_JOIN_HALVES
    XSTATE_RECORD 4
    mov [rbx + MODEL_XSS], r11
endm

; each modeled component has an independent nonzero or initial value
XS_SAVE macro address, kind
    local component, userCet, generic, next, done
    lea r12, address
    if kind eq 7
        mov r11, 3
    else
        XSTATE_JOIN_HALVES
    endif
    XSTATE_RECORD kind
    if kind ne 7
        mov qword ptr [r12 + 200h], 0
        if kind eq 5
            mov [r12 + 208h], r11
            bts qword ptr [r12 + 208h], 63
        endif
    endif
    xor edi, edi
component:
    bt r11, rdi
    jnc next
    cmp edi, 11
    je userCet
    cmp edi, 12
    jne generic
    if kind eq 5
        mov rsi, [rbx + MODEL_CET_S]
        or rsi, [rbx + MODEL_CET_S + 8]
        or rsi, [rbx + MODEL_CET_S + 10h]
        jz next
        mov rsi, [rbx + MODEL_CET_S]
        mov [r12 + MODEL_CET_S_IMAGE], rsi
        mov rsi, [rbx + MODEL_CET_S + 8]
        mov [r12 + MODEL_CET_S_IMAGE + 8], rsi
        mov rsi, [rbx + MODEL_CET_S + 10h]
        mov [r12 + MODEL_CET_S_IMAGE + 10h], rsi
        bts qword ptr [r12 + 200h], 12
    endif
    jmp next
userCet:
    if kind eq 5
        mov rsi, [rbx + MODEL_CET_U]
        or rsi, [rbx + MODEL_CET_U + 8]
        jz next
        mov rsi, [rbx + MODEL_CET_U]
        mov [r12 + MODEL_CET_U_IMAGE], rsi
        mov rsi, [rbx + MODEL_CET_U + 8]
        mov [r12 + MODEL_CET_U_IMAGE + 8], rsi
        bts qword ptr [r12 + 200h], 11
    endif
    jmp next
generic:
    mov rsi, [rbx + rdi * 8 + MODEL_LIVE]
    if kind eq 5
        test rsi, rsi
        jz next
    endif
    mov [r12 + rdi * 8], rsi
    if kind ne 7
        test rsi, rsi
        jz next
        bts qword ptr [r12 + 200h], rdi
    endif
next:
    inc edi
    cmp edi, 64
    jb component
done:
endm

XS_RESTORE macro address, kind
    local component, userCet, userInitial, generic, next, initialize, writeValue, cetInitial
    lea r12, address
    if kind eq 10
        mov r11, 3
    else
        XSTATE_JOIN_HALVES
    endif
    XSTATE_RECORD kind
    xor edi, edi
component:
    bt r11, rdi
    jnc next
    cmp edi, 11
    je userCet
    cmp edi, 12
    jne generic
    if kind eq 8
        bt qword ptr [r12 + 200h], 12
        jnc cetInitial
        mov rsi, [r12 + MODEL_CET_S_IMAGE]
        mov [rbx + MODEL_CET_S], rsi
        mov rsi, [r12 + MODEL_CET_S_IMAGE + 8]
        mov [rbx + MODEL_CET_S + 8], rsi
        mov rsi, [r12 + MODEL_CET_S_IMAGE + 10h]
        mov [rbx + MODEL_CET_S + 10h], rsi
        jmp next
cetInitial:
        mov qword ptr [rbx + MODEL_CET_S], 0
        mov qword ptr [rbx + MODEL_CET_S + 8], 0
        mov qword ptr [rbx + MODEL_CET_S + 10h], 0
    endif
    jmp next
userCet:
    if kind eq 8
        bt qword ptr [r12 + 200h], 11
        jnc userInitial
        mov rsi, [r12 + MODEL_CET_U_IMAGE]
        mov [rbx + MODEL_CET_U], rsi
        mov rsi, [r12 + MODEL_CET_U_IMAGE + 8]
        mov [rbx + MODEL_CET_U + 8], rsi
        jmp next
userInitial:
        mov qword ptr [rbx + MODEL_CET_U], 0
        mov qword ptr [rbx + MODEL_CET_U + 8], 0
    endif
    jmp next
generic:
    if kind ne 10
        bt qword ptr [r12 + 200h], rdi
        jnc initialize
    endif
    mov rsi, [r12 + rdi * 8]
    jmp writeValue
initialize:
    xor esi, esi
writeValue:
    mov [rbx + rdi * 8 + MODEL_LIVE], rsi
next:
    inc edi
    cmp edi, 64
    jb component
endm

XS_SAVE_S macro address
    XS_SAVE address, 5
endm
XS_SAVE_U macro address
    XS_SAVE address, 6
endm
XS_SAVE_FX macro address
    XS_SAVE address, 7
endm
XS_RESTORE_S macro address
    XS_RESTORE address, 8
endm
XS_RESTORE_U macro address
    XS_RESTORE address, 9
endm
XS_RESTORE_FX macro address
    XS_RESTORE address, 10
endm

.code
PUBLIC HvTestNativeXstateTransfer
HvTestNativeXstateTransfer proc frame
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
    .endprolog
    mov rbp, rcx
    mov rbx, rdx
    ; no calls occur while rsp names the caller-owned guest frame
    mov r13, rsp
    mov rsp, rbp
    NATIVE_SAVE_XSTATE rsp, byte ptr [rbx + MODEL_MODE], byte ptr [rbx + MODEL_XSAVES], qword ptr [rbx + MODEL_FIXED_USER], qword ptr [rbx + MODEL_FIXED_XSS], XS_GET_XCR, XS_SET_XCR, XS_READ_MSR, XS_WRITE_MSR, XS_SAVE_S, XS_SAVE_U, XS_SAVE_FX
    NATIVE_RESTORE_HOST_XSTATE_SELECTORS rsp, byte ptr [rbx + MODEL_MODE], byte ptr [rbx + MODEL_XSAVES], XS_SET_XCR, XS_WRITE_MSR
    mov rsp, r13
    mov rax, [rbx + MODEL_XCR0]
    mov [rbx + MODEL_ROOT_XCR0], rax
    mov rax, [rbx + MODEL_XSS]
    mov [rbx + MODEL_ROOT_XSS], rax
    xor edi, edi
clobber:
    mov rax, 0BAD0000000000000h
    add rax, rdi
    mov [rbx + rdi * 8 + MODEL_LIVE], rax
    inc edi
    cmp edi, 64
    jb clobber
    mov rax, 1111111111111111h
    mov [rbx + MODEL_CET_S], rax
    mov rax, 2222222222222222h
    mov [rbx + MODEL_CET_S + 8], rax
    mov rax, 3333333333333333h
    mov [rbx + MODEL_CET_S + 10h], rax
    mov rax, 4444444444444444h
    mov [rbx + MODEL_CET_U], rax
    mov rax, 5555555555555555h
    mov [rbx + MODEL_CET_U + 8], rax
    mov r8, 1122334455667788h
    mov r9, 8877665544332211h
    mov r10, rbp
    cmp qword ptr [rbx + MODEL_NATIVE], 0
    jne nativeRestore
    mov rsp, rbp
    NATIVE_RESTORE_XSTATE rsp, byte ptr [rbx + MODEL_MODE], byte ptr [rbx + MODEL_XSAVES], qword ptr [rbx + MODEL_FIXED_USER], qword ptr [rbx + MODEL_FIXED_XSS], XS_SET_XCR, XS_WRITE_MSR, XS_RESTORE_S, XS_RESTORE_U, XS_RESTORE_FX
    mov rsp, r13
    jmp restored
nativeRestore:
    NATIVE_RESTORE_XSTATE r10, byte ptr [rbx + MODEL_MODE], byte ptr [rbx + MODEL_XSAVES], qword ptr [rbx + MODEL_FIXED_USER], qword ptr [rbx + MODEL_FIXED_XSS], XS_SET_XCR, XS_WRITE_MSR, XS_RESTORE_S, XS_RESTORE_U, XS_RESTORE_FX
restored:
    mov [rbx + MODEL_R8], r8
    mov [rbx + MODEL_R9], r9
    mov [rbx + MODEL_R10], r10
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
HvTestNativeXstateTransfer endp

; the outer probe checks the wrapper's ABI with every nonvolatile GPR seeded
PUBLIC HvTestNativeXstateTransferAbi
HvTestNativeXstateTransferAbi proc frame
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
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov rbx, 1111111111111111h
    mov rbp, 2222222222222222h
    mov rsi, 3333333333333333h
    mov rdi, 4444444444444444h
    mov r12, 5555555555555555h
    mov r13, 6666666666666666h
    mov r14, 7777777777777777h
    mov r15, 8888888888888888h
    call HvTestNativeXstateTransfer
    xor eax, eax
    mov rdx, 1111111111111111h
    cmp rbx, rdx
    jne abiDone
    mov rdx, 2222222222222222h
    cmp rbp, rdx
    jne abiDone
    mov rdx, 3333333333333333h
    cmp rsi, rdx
    jne abiDone
    mov rdx, 4444444444444444h
    cmp rdi, rdx
    jne abiDone
    mov rdx, 5555555555555555h
    cmp r12, rdx
    jne abiDone
    mov rdx, 6666666666666666h
    cmp r13, rdx
    jne abiDone
    mov rdx, 7777777777777777h
    cmp r14, rdx
    jne abiDone
    mov rdx, 8888888888888888h
    cmp r15, rdx
    jne abiDone
    mov eax, 1
abiDone:
    add rsp, 28h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
HvTestNativeXstateTransferAbi endp
end
