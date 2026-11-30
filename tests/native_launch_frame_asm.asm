include native_launch_frame.inc
include native_launch_stack.inc

OBS_MODE equ 0
OBS_REQUEST_FLAGS equ 8
OBS_EXPECT_FLAGS equ 10h
OBS_SEEN_FLAGS equ 18h
OBS_CALLER_RSP equ 20h
OBS_FRAME_RSP equ 28h
OBS_ANCHOR equ 30h
OBS_TEMP_RSP equ 38h
OBS_ORIGINAL_R13 equ 40h
OBS_MXCSR equ 50h
OBS_SEEN_MXCSR equ 58h
OBS_GPRS equ 60h
OBS_HOME equ 0D8h
OBS_ROUTE equ 0F8h
OBS_XMMS equ 100h
OBS_FRAME equ 1A0h
OBS_SEED_XMMS equ 330h
OBS_INNER equ 3D0h
OBS_SEED_RBP equ 3D8h
extern HvTestNestedLaunchUnwind:proc

.const
clobberMxcsr dword 1F80h
.code
public HvTestLaunchFrameReady, HvTestLaunchTemporaryCall
public HvTestLaunchRestore, HvTestLaunchEpilog, HvTestLaunchReturn
public HvTestLaunchGuestEntry, HvTestLaunchGuestRestore
public HvTestLaunchGuestEpilog, HvTestLaunchGuestReturn
public HvTestLaunchStatusCapture
public HvTestNativeLaunchFrame, HvTestNativeLaunchStatus, HvTestLaunchFrameEntry
public HvTestNativeLaunchStackGuard

; the shared guard never touches the substituted stack pointer
HvTestNativeLaunchStackGuard proc frame
    .endprolog
    mov r9, rcx
    mov rcx, rdx
    mov rax, rsp
    mov rsp, r8
    NATIVE_LAUNCH_STACK_CHECK r9, testStackRejected
    mov rsp, rax
    mov eax, 1
    ret
testStackRejected:
    mov rsp, rax
    mov eax, 0
    ret
HvTestNativeLaunchStackGuard endp

HvTestLaunchFrameEntry proc frame
    NATIVE_LAUNCH_FRAME_PROLOG HvTestLaunchFrameReady
    mov rax, [rbp + 0E8h]
    lea rdx, [rbp - 80h]
    mov [rax + OBS_FRAME_RSP], rdx
    mov [rax + OBS_ANCHOR], rbp
    mov r8d, 0
copyFrame:
    mov r9, [rdx + r8 * 8]
    mov [rax + r8 * 8 + OBS_FRAME], r9
    inc r8
    cmp r8, 31h
    jne copyFrame
    test qword ptr [rax + OBS_MODE], 4
    jz notOuterFrame
    mov rcx, [rax + OBS_INNER]
    sub rsp, 20h
    call HvTestNativeLaunchFrame
    add rsp, 20h
    mov rax, [rbp + 0E8h]
    mov qword ptr [rax + OBS_ROUTE], 3
    jmp HvTestLaunchRestore
notOuterFrame:
    test qword ptr [rax + OBS_MODE], 8
    jz noNestedUnwind
    cld
    mov rcx, rax
    sub rsp, 20h
    call HvTestNestedLaunchUnwind
    add rsp, 20h
    mov rax, [rbp + 0E8h]
noNestedUnwind:
    sub rsp, 20h
HvTestLaunchTemporaryCall::
    mov [rax + OBS_TEMP_RSP], rsp
    call HvTestLaunchClobber
    mov rax, [rbp + 0E8h]
    test qword ptr [rax + OBS_MODE], 2
    jnz keepTemporaryArea
    add rsp, 20h
keepTemporaryArea:
    test qword ptr [rax + OBS_MODE], 1
    jnz HvTestLaunchGuestEntry
    mov qword ptr [rax + OBS_ROUTE], 1
HvTestLaunchRestore::
    NATIVE_LAUNCH_FRAME_RESTORE HvTestLaunchEpilog, HvTestLaunchReturn
HvTestLaunchFrameEntry endp

; only the entry after this synthetic prologue is reached by the guest-style jump
HvTestLaunchGuestFrame proc frame
    NATIVE_LAUNCH_FRAME_PROLOG guestSyntheticReady
HvTestLaunchGuestEntry::
    db 0F3h, 00Fh, 01Eh, 0FAh
    mov rax, [rbp + 0E8h]
    mov qword ptr [rax + OBS_ROUTE], 2
HvTestLaunchGuestRestore::
    NATIVE_LAUNCH_FRAME_RESTORE HvTestLaunchGuestEpilog, HvTestLaunchGuestReturn
HvTestLaunchGuestFrame endp

HvTestLaunchClobber proc
    pxor xmm6, xmm6
    pxor xmm7, xmm7
    pxor xmm8, xmm8
    pxor xmm9, xmm9
    pxor xmm10, xmm10
    pxor xmm11, xmm11
    pxor xmm12, xmm12
    pxor xmm13, xmm13
    pxor xmm14, xmm14
    pxor xmm15, xmm15
    ldmxcsr dword ptr [clobberMxcsr]
    mov rax, -1
    mov rcx, -2
    mov rdx, -3
    mov rbx, -4
    mov rsi, -6
    mov rdi, -7
    mov r8, -8
    mov r9, -9
    mov r10, -10
    mov r11, -11
    mov r12, -12
    mov r13, -13
    mov r14, -14
    mov r15, -15
    stc
    std
    ret
HvTestLaunchClobber endp

SAVE_VECTOR macro number, slot
    movdqu xmmword ptr [rsp + slot], xmm&number
    .savexmm128 xmm&number, slot
endm
SEED_VECTOR macro number, slot
    movdqu xmm&number, xmmword ptr [rcx + OBS_SEED_XMMS + slot]
endm
RECORD_GPR macro name, slot
    mov [rcx + OBS_GPRS + slot], name
endm
RECORD_VECTOR macro number, slot
    movdqu xmmword ptr [rcx + OBS_XMMS + slot], xmm&number
endm
RESTORE_VECTOR macro number, slot
    movdqu xmm&number, xmmword ptr [r13 + slot]
endm

HvTestNativeLaunchFrame proc frame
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
    lea r13, [rsp]
    .setframe r13, 0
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
    mov [rsp + 0C0h], rcx
    stmxcsr [rsp + 0D0h]
    mov [rcx + OBS_CALLER_RSP], rsp
    mov [rcx + OBS_ORIGINAL_R13], r13
    mov rax, 1111222233334444h
    mov [rsp], rax
    mov rax, 5555666677778888h
    mov [rsp + 8], rax
    mov rax, 9999AAAABBBBCCCCh
    mov [rsp + 10h], rax
    mov rax, 0DDDDEEEEFFFF0000h
    mov [rsp + 18h], rax
    ldmxcsr dword ptr [rcx + OBS_MXCSR]
    SEED_VECTOR 6, 0
    SEED_VECTOR 7, 10h
    SEED_VECTOR 8, 20h
    SEED_VECTOR 9, 30h
    SEED_VECTOR 10, 40h
    SEED_VECTOR 11, 50h
    SEED_VECTOR 12, 60h
    SEED_VECTOR 13, 70h
    SEED_VECTOR 14, 80h
    SEED_VECTOR 15, 90h
    pushfq
    pop rax
    and rax, -0CD6h
    or rax, [rcx + OBS_REQUEST_FLAGS]
    mov [rcx + OBS_EXPECT_FLAGS], rax
    push rax
    popfq
    mov rax, 0A1A2A3A4A5A6A7A8h
    mov rdx, 0D1D2D3D4D5D6D7D8h
    mov rbx, 0B1B2B3B4B5B6B7B8h
    mov rbp, [rcx + OBS_SEED_RBP]
    mov rsi, 5152535455565758h
    mov rdi, 6162636465666768h
    mov r8, 8182838485868788h
    mov r9, 9192939495969798h
    mov r10, 0A0A1A2A3A4A5A6A7h
    mov r11, 0B0B1B2B3B4B5B6B7h
    mov r12, 0C0C1C2C3C4C5C6C7h
    mov r14, 0E0E1E2E3E4E5E6E7h
    mov r15, 0F0F1F2F3F4F5F6F7h
    call HvTestLaunchFrameEntry
    mov [rcx + 48h], rsp
    ; capture flags before any arithmetic, then normalize DF before returning to C++
    pushfq
    pop qword ptr [rcx + OBS_SEEN_FLAGS]
    RECORD_GPR rax, 0
    RECORD_GPR rcx, 8
    RECORD_GPR rdx, 10h
    RECORD_GPR rbx, 18h
    RECORD_GPR rbp, 20h
    RECORD_GPR rsi, 28h
    RECORD_GPR rdi, 30h
    RECORD_GPR r8, 38h
    RECORD_GPR r9, 40h
    RECORD_GPR r10, 48h
    RECORD_GPR r11, 50h
    RECORD_GPR r12, 58h
    RECORD_GPR r13, 60h
    RECORD_GPR r14, 68h
    RECORD_GPR r15, 70h
    RECORD_VECTOR 6, 0
    RECORD_VECTOR 7, 10h
    RECORD_VECTOR 8, 20h
    RECORD_VECTOR 9, 30h
    RECORD_VECTOR 10, 40h
    RECORD_VECTOR 11, 50h
    RECORD_VECTOR 12, 60h
    RECORD_VECTOR 13, 70h
    RECORD_VECTOR 14, 80h
    RECORD_VECTOR 15, 90h
    stmxcsr [rcx + OBS_SEEN_MXCSR]
    mov rax, [rsp]
    mov [rcx + OBS_HOME], rax
    mov rax, [rsp + 8]
    mov [rcx + OBS_HOME + 8], rax
    mov rax, [rsp + 10h]
    mov [rcx + OBS_HOME + 10h], rax
    mov rax, [rsp + 18h]
    mov [rcx + OBS_HOME + 18h], rax
    cld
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
    ldmxcsr [r13 + 0D0h]
    lea rsp, [r13 + 0D8h]
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
HvTestNativeLaunchFrame endp

HvTestNativeLaunchStatus proc frame
    .endprolog
    cmp ecx, 1
    je statusCarry
    cmp ecx, 40h
    je statusZero
    cmp ecx, 41h
    je statusBoth
    mov eax, 1
    or eax, eax
    jmp statusReady
statusCarry:
    mov eax, 1
    or eax, eax
    stc
    jmp statusReady
statusZero:
    xor eax, eax
    jmp statusReady
statusBoth:
    xor eax, eax
    stc
statusReady:
HvTestLaunchStatusCapture::
    NATIVE_LAUNCH_CAPTURE_STATUS
    ret
HvTestNativeLaunchStatus endp
end
