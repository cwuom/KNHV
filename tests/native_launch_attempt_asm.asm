KNHV_ASM_NO_RUNTIME_EXTERNS equ 1
include vmx_asm.inc
include native_far_call.inc
include native_launch_frame.inc
include native_xstate_transfer.inc
include native_launch_attempt.inc

.data
public testMode, testXsaves, testUser, testSupervisor
testMode byte 0
testXsaves byte 0
align 8
testUser qword 0
testSupervisor qword 0

; these offsets are fixture-only selector and history fields, not kernel layout
FIXTURE_GET_XCR macro
    mov rax, [rdi + 0C8h]
    mov rdx, rax
    shr rdx, 20h
endm
FIXTURE_SET_XCR macro
    mov r8d, edx
    shl r8, 20h
    mov r9d, eax
    or r8, r9
    mov [rdi + 0C8h], r8
endm
FIXTURE_READ_MSR macro
    mov rax, [rdi + 0D0h]
    mov rdx, rax
    shr rdx, 20h
endm
FIXTURE_WRITE_MSR macro
    mov r8d, edx
    shl r8, 20h
    mov r9d, eax
    or r8, r9
    mov [rdi + 0D0h], r8
endm
FIXTURE_SAVE_STANDARD macro operand
    mov r8d, edx
    shl r8, 20h
    mov r9d, eax
    or r8, r9
    mov [rdi + 0F0h], r8
    fxsave64 operand
    mov [rsi + 200h], r8
    mov qword ptr [rsi + 208h], 0
    mov rax, [rdi + 0E8h]
    mov [rsi + 240h], rax
endm
FIXTURE_ZERO_RESTORE macro operand
    local invalid, done
    test eax, eax
    jnz invalid
    test edx, edx
    jnz invalid
    mov r8, [rsi + 200h]
    or r8, [rsi + 208h]
    or r8, [rsi + 210h]
    or r8, [rsi + 218h]
    or r8, [rsi + 220h]
    or r8, [rsi + 228h]
    or r8, [rsi + 230h]
    or r8, [rsi + 238h]
    jnz invalid
    inc qword ptr [rdi + 0E0h]
    jmp done
invalid:
    inc qword ptr [rdi + 0D8h]
done:
endm
FIXTURE_XSAVES macro operand
    local invalid, done
    cmp qword ptr [rdi + 0E0h], 1
    jne invalid
    FIXTURE_SAVE_STANDARD operand
    mov rax, 8000000000000000h
    or rax, [rdi + 0F0h]
    mov [rsi + 208h], rax
    jmp done
invalid:
    inc qword ptr [rdi + 0D8h]
done:
endm
FIXTURE_SAVE_SUPERVISOR macro operand
    NATIVE_ATTEMPT_SAVE_SUPERVISOR operand, FIXTURE_ZERO_RESTORE, FIXTURE_XSAVES
endm

.code
public HvTestNativeLaunchAttempt
public HvTestAttemptFarEntry, HvTestAttemptFarReturn, HvTestAttemptRetfq

; the wrapper supplies a real RBP anchor while preserving its own caller
HvTestNativeLaunchAttempt proc frame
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
    sub rsp, 0C8h
    .allocstack 0C8h
    movdqu [rsp + 20h], xmm6
    .savexmm128 xmm6, 20h
    movdqu [rsp + 30h], xmm7
    .savexmm128 xmm7, 30h
    movdqu [rsp + 40h], xmm8
    .savexmm128 xmm8, 40h
    movdqu [rsp + 50h], xmm9
    .savexmm128 xmm9, 50h
    movdqu [rsp + 60h], xmm10
    .savexmm128 xmm10, 60h
    movdqu [rsp + 70h], xmm11
    .savexmm128 xmm11, 70h
    movdqu [rsp + 80h], xmm12
    .savexmm128 xmm12, 80h
    movdqu [rsp + 90h], xmm13
    .savexmm128 xmm13, 90h
    movdqu [rsp + 0A0h], xmm14
    .savexmm128 xmm14, 0A0h
    movdqu [rsp + 0B0h], xmm15
    .savexmm128 xmm15, 0B0h
    .endprolog
    mov [rsp], r8
    mov ebx, 1111h
    lea rbp, [rsp + 0A0h]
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
    movdqa xmm0, xmm6
    test rcx, rcx
    jz testCall
    test rcx, 3Fh
    jnz testCall
    mov rax, rcx
    shl rax, 10h
    sar rax, 10h
    cmp rax, rcx
    jne testCall
    cmp qword ptr [rcx + 28h], 0
    jne testKeepFrame
    lea rax, [rsp + 20h]
    mov [rcx + 28h], rax
testKeepFrame:
    cmp qword ptr [rcx + 70h], 0
    jne testCall
    lea rax, HvTestAttemptFarReturn
    mov [rcx + 70h], rax
testCall:
    call HvTestAttemptOuter
    mov r8, [rsp]
    mov [r8], rax
    mov [r8 + 8], rbx
    mov [r8 + 10h], rbp
    mov [r8 + 18h], rsi
    mov [r8 + 20h], rdi
    mov [r8 + 28h], r12
    mov [r8 + 30h], r13
    mov [r8 + 38h], r14
    mov [r8 + 40h], r15
    movdqu [r8 + 50h], xmm6
    movdqu [r8 + 60h], xmm7
    movdqu [r8 + 70h], xmm8
    movdqu [r8 + 80h], xmm9
    movdqu [r8 + 90h], xmm10
    movdqu [r8 + 0A0h], xmm11
    movdqu [r8 + 0B0h], xmm12
    movdqu [r8 + 0C0h], xmm13
    movdqu [r8 + 0D0h], xmm14
    movdqu [r8 + 0E0h], xmm15
    movdqu xmm6, [rsp + 20h]
    movdqu xmm7, [rsp + 30h]
    movdqu xmm8, [rsp + 40h]
    movdqu xmm9, [rsp + 50h]
    movdqu xmm10, [rsp + 60h]
    movdqu xmm11, [rsp + 70h]
    movdqu xmm12, [rsp + 80h]
    movdqu xmm13, [rsp + 90h]
    movdqu xmm14, [rsp + 0A0h]
    movdqu xmm15, [rsp + 0B0h]
    add rsp, 0C8h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
HvTestNativeLaunchAttempt endp

HvTestAttemptOuter proc frame
    NATIVE_FAR_OUTER_PROLOG testAllocated, testFlags
    NATIVE_FAR_ENTER HvTestAttemptFarEntry
HvTestAttemptFarReturn::
    NATIVE_FAR_OUTER_EPILOG testNearReturn
HvTestAttemptOuter endp

HvTestAttemptBody proc frame
    NATIVE_LAUNCH_ATTEMPT_BODY_PROLOG HvTestAttemptFarEntry
    mov [rsp + 88h], rdx
    NATIVE_CAPTURE_LAUNCH_ATTEMPT testRejected, HvTestAttemptFarReturn, testMode, testXsaves, testUser, testSupervisor, FIXTURE_GET_XCR, FIXTURE_SET_XCR, FIXTURE_READ_MSR, FIXTURE_WRITE_MSR, FIXTURE_SAVE_SUPERVISOR, FIXTURE_SAVE_STANDARD, fxsave64
    mov r10, rdi
    NATIVE_LAUNCH_ATTEMPT_RESTORE
    cmp rsi, 3333h
    jne testEarlyRecord
    cmp rdi, 4444h
    jne testEarlyRecord
    cmp r14, 7777h
    jne testEarlyRecord
    cmp r15, 8888h
    jne testEarlyRecord
    mov qword ptr [r10 + 100h], 1
testEarlyRecord:
    cmp qword ptr [rsp + 88h], 1
    jne testZeroFlag
    mov eax, 1
    cmp eax, 2
    jmp testCaptureFlags
testZeroFlag:
    xor eax, eax
testCaptureFlags:
    NATIVE_LAUNCH_CAPTURE_STATUS
    mov [r10 + 0B8h], rax
    mov qword ptr [r10], 3
    jmp testReturned
testRejected:
    mov rax, VMX_LAUNCH_MARKER_FAILURE_MAGIC
testReturned:
    NATIVE_LAUNCH_ATTEMPT_RESTORE
HvTestAttemptRetfq::
    db 048h, 0CBh
HvTestAttemptBody endp
end
