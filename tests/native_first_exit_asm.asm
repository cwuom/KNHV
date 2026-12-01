KNHV_ASM_NO_RUNTIME_EXTERNS equ 1
include vmx_asm.inc
include native_vm_entry.inc
include native_root_nmi.inc
extern gFirstExitFixture:qword

FIXTURE_FIRST_HOST_STEP macro invalid
    mov r15, gFirstExitFixture
    inc qword ptr [r15 + 0F0h]
    mov r14, [r15 + 0F0h]
    cmp r14, [r15 + 0E8h]
    je invalid
endm
FIXTURE_FIRST_BAD_READ macro value
    local done
    mov r11, [r15 + 0E8h]
    bt r11, 32
    jnc done
    mov r14, [r15 + 0F0h]
    cmp r11d, r14d
    jne done
    xor value, 1
done:
endm
NATIVE_FIRST_LOAD_ENTRY macro
    mov r15, gFirstExitFixture
    mov rax, [r15]
    add rax, 1000h
endm
NATIVE_FIRST_CURRENT macro value, invalid, scratch
    mov r15, gFirstExitFixture
    inc qword ptr [r15 + 0F8h]
    mov value, [r15 + 10h]
endm
NATIVE_FIRST_CR3 macro value, invalid
    mov r15, gFirstExitFixture
    mov value, [r15 + 38h]
endm
NATIVE_FIRST_CR4 macro value, invalid
    mov r15, gFirstExitFixture
    mov value, [r15 + 40h]
endm
NATIVE_FIRST_READ macro field, value, invalid
    local selected, qualification, hostRip, hostRsp
    mov r15, gFirstExitFixture
    inc qword ptr [r15 + 70h]
    mov r14, [r15 + 70h]
    cmp r14, [r15 + 80h]
    je invalid
    cmp r14, 16
    ja invalid
    mov qword ptr [r15 + r14*8 + 0F8h], field
    if field eq 4402h
        mov value, [r15 + 18h]
    elseif field eq 6400h
        mov value, [r15 + 20h]
    elseif field eq 6C16h
        mov value, [r15 + 28h]
    elseif field eq 6C14h
        mov value, [r15 + 30h]
    else
        inc qword ptr [r15 + 90h]
        jmp invalid
    endif
endm
NATIVE_FIRST_WRITE macro field, value, invalid
    mov r15, gFirstExitFixture
    inc qword ptr [r15 + 78h]
    mov r14, [r15 + 78h]
    cmp r14, [r15 + 88h]
    je invalid
    if field eq 6C16h
        mov [r15 + 28h], value
    elseif field eq 6C14h
        mov [r15 + 30h], value
    else
        inc qword ptr [r15 + 90h]
        jmp invalid
    endif
endm
NATIVE_FIRST_GET_XCR macro invalid
    FIXTURE_FIRST_HOST_STEP invalid
    mov rax, [r15 + 48h]
    FIXTURE_FIRST_BAD_READ eax
    mov rdx, rax
    shr rdx, 20h
endm
NATIVE_FIRST_SET_XCR macro invalid
    FIXTURE_FIRST_HOST_STEP invalid
    mov r9d, edx
    shl r9, 20h
    mov r8d, eax
    or r9, r8
    mov [r15 + 48h], r9
    inc qword ptr [r15 + 0D8h]
endm
NATIVE_FIRST_READ_MSR macro invalid
    local selected, xss, debugctl
    FIXTURE_FIRST_HOST_STEP invalid
    cmp ecx, MSR_IA32_XSS
    je xss
    cmp ecx, MSR_IA32_DEBUGCTL
    je debugctl
    mov rax, [r15 + 68h]
    jmp selected
xss:
    mov rax, [r15 + 50h]
    jmp selected
debugctl:
    mov rax, [r15 + 60h]
selected:
    FIXTURE_FIRST_BAD_READ eax
    mov rdx, rax
    shr rdx, 20h
endm
NATIVE_FIRST_WRITE_MSR macro invalid
    local selected, xss, debugctl
    FIXTURE_FIRST_HOST_STEP invalid
    mov r9d, edx
    shl r9, 20h
    mov r8d, eax
    or r9, r8
    inc qword ptr [r15 + 0E0h]
    cmp ecx, MSR_IA32_XSS
    je xss
    cmp ecx, MSR_IA32_DEBUGCTL
    je debugctl
    mov [r15 + 68h], r9
    jmp selected
xss:
    mov [r15 + 50h], r9
    jmp selected
debugctl:
    mov [r15 + 60h], r9
selected:
endm
NATIVE_FIRST_GET_DR7 macro value, invalid
    FIXTURE_FIRST_HOST_STEP invalid
    mov value, [r15 + 58h]
    FIXTURE_FIRST_BAD_READ value
endm
NATIVE_FIRST_SET_DR7 macro value, invalid
    FIXTURE_FIRST_HOST_STEP invalid
    mov [r15 + 58h], value
endm
include native_first_exit.inc
.data
public firstTestMode, firstTestXsaves
firstTestMode byte 0
firstTestXsaves byte 0
.code
public HvTestNativeFirstExit, firstTestEntry, firstTestNormal, firstTestEnd
HvTestNativeFirstExit proc frame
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
    mov gFirstExitFixture, rcx
    mov [rcx + 0A0h], rsp
    mov rsp, [rcx + 8]
    mov eax, 0A100h
    mov ecx, 0A101h
    mov edx, 0A102h
    mov ebx, 0A103h
    mov ebp, 0A104h
    mov esi, 0A105h
    mov edi, 0A106h
    mov r8d, 0A107h
    mov r9d, 0A108h
    mov r10d, 0A109h
    mov r11d, 0A10Ah
    mov r12d, 0A10Bh
    mov r13d, 0A10Ch
    mov r14d, 0A10Dh
    mov r15d, 0A10Eh
firstTestEntry::
    NATIVE_FIRST_EXIT_SAVE_GPRS
    mov r15, gFirstExitFixture
    cmp qword ptr [r15 + 0A8h], 1
    je firstTestNmi
    NATIVE_CLASSIFY_FIRST_EXIT firstTestNormal, firstTestLate, firstTestInvalid, firstTestEntry, firstTestNormal
firstTestNormal::
    NATIVE_RESTORE_GPRS
    NATIVE_FIRST_EXIT_SAVE_GPRS
    mov r15, gFirstExitFixture
    mov qword ptr [r15 + 98h], 1
    jmp firstTestReturn
firstTestLate:
    NATIVE_FIRST_EXIT_HOST_READY firstTestInvalid, firstTestMode, firstTestXsaves
    mov r15, gFirstExitFixture
    mov qword ptr [r15 + 98h], 2
    jmp firstTestReturn
firstTestNmi:
    NATIVE_RESTORE_GPRS
    NATIVE_SAVE_ROOT_NMI_GPRS
    sub rsp, 10h
    mov r15, gFirstExitFixture
    mov rax, [r15]
    add rax, 1040h
    NATIVE_LATCH_ROOT_NMI firstTestInvalid, firstTestLatched
firstTestLatched:
    sub rax, 40h
    mov r13, [r15 + 0D0h]
    NATIVE_OBSERVE_FIRST_EXIT_NMI firstTestNmiNormal, firstTestNmiHandled, firstTestInvalid, firstTestEntry, firstTestEnd, firstTestNormal
firstTestNmiNormal:
    mov r15, gFirstExitFixture
    mov qword ptr [r15 + 98h], 10
    jmp firstTestNmiObserved
firstTestNmiHandled:
    mov r15, gFirstExitFixture
    mov qword ptr [r15 + 98h], 11
firstTestNmiObserved:
    mov [r15 + 0B8h], rax
    mov [r15 + 0C0h], r13
    mov [r15 + 0C8h], rsp
    add rsp, 10h
    NATIVE_RESTORE_ROOT_NMI_GPRS
    NATIVE_FIRST_EXIT_SAVE_GPRS
    mov r15, gFirstExitFixture
    jmp firstTestReturn
firstTestInvalid:
    mov r15, gFirstExitFixture
    mov qword ptr [r15 + 98h], 0
firstTestReturn:
    mov rsp, [r15 + 0A0h]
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
firstTestEnd::
HvTestNativeFirstExit endp
end
