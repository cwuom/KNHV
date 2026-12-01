KNHV_ASM_NO_RUNTIME_EXTERNS equ 1
KNHV_NATIVE_HOST_MEMORY equ 1
include vmx_asm.inc
include native_root_nmi.inc
include native_xstate_transfer.inc
NATIVE_RECOVERY_CURRENT macro value, invalid, scratch:=<qword ptr [rsp + 58h]>
    mov r9, gRecoveryFixture
    inc qword ptr [r9 + 0D0h]
    cmp qword ptr [r9 + 10h], 1
    je invalid
    mov value, [r9 + 20h]
endm
NATIVE_RECOVERY_READ macro field, invalid
    local scan, found, bad, finish
    push rax
    push r8
    push r9
    mov r9, gRecoveryFixture
    inc qword ptr [r9 + 18h]
    cmp qword ptr [r9 + 10h], field
    je bad
    mov r8, [r9 + 0A0h]
    add r9, 46C0h
scan:
    test r8, r8
    jz bad
    cmp qword ptr [r9], field
    je found
    add r9, 10h
    dec r8
    jmp scan
found:
    mov rdx, [r9 + 8]
    pop r9
    pop r8
    pop rax
    jmp finish
bad:
    pop r9
    pop r8
    pop rax
    jmp invalid
finish:
endm
NATIVE_RECOVERY_MOCK_FLAGS macro
    local setCF, setZF, flagsDone
    cmp r9d, 1
    je setCF
    cmp r9d, 40h
    je setZF
    mov eax, 1
    or eax, eax
    jmp flagsDone
setZF:
    xor eax, eax
    jmp flagsDone
setCF:
    mov eax, 1
    or eax, eax
    stc
flagsDone:
endm
NATIVE_RECOVERY_LOAD macro invalid
    mov r9, gRecoveryFixture
    inc qword ptr [r9 + 1B0h]
    cmp qword ptr [r9 + 10h], 3
    je invalid
    mov rax, [r12 + 30h]
    mov [r9 + 20h], rax
endm
NATIVE_RECOVERY_PREPARE macro
    local prepared, checkPending
    mov r9, gRecoveryFixture
    inc qword ptr [r9 + 1C8h]
    cmp qword ptr [r9 + 10h], 4
    jne checkPending
    mov rax, 100000000h
    lock or qword ptr [r12 + 58h], rax
checkPending:
    cmp qword ptr [r9 + 10h], 5
    jne prepared
    mov rax, [r12 + 170h]
    mov qword ptr [rax + 28h], 1
prepared:
    mov rax, [r9 + 1D0h]
endm
NATIVE_RECOVERY_LAUNCH macro
    local early, noRace
    mov r9, gRecoveryFixture
    inc qword ptr [r9 + 1B8h]
    cmp qword ptr [r9 + 10h], 6
    jne noRace
    mov rax, 100000000h
    lock or qword ptr [r12 + 58h], rax
    mov rax, [r12 + 170h]
    mov qword ptr [rax + 28h], 1
noRace:
    cmp qword ptr [r9 + 1C0h], 0
    jne early
    jmp fixtureMiniGuest
early:
    mov r9, [r9 + 1C0h]
    NATIVE_RECOVERY_MOCK_FLAGS
endm
NATIVE_RECOVERY_CPU macro operation, operand
    local scan, found, missing, msrDone, clearRecovery, clearDone
    ifidni <operation>, <CR0R>
        mov r9, gRecoveryFixture
        mov operand, [r9 + 28h]
    elseifidni <operation>, <CR3R>
        mov r9, gRecoveryFixture
        mov operand, [r9 + 30h]
        cmp qword ptr [r9 + 10h], 2
        jne @F
        xor operand, 1000h
@@:
    elseifidni <operation>, <CR4R>
        mov r9, gRecoveryFixture
        mov operand, [r9 + 38h]
    elseifidni <operation>, <CR0W>
        mov r9, gRecoveryFixture
        mov [r9 + 28h], operand
    elseifidni <operation>, <CR3W>
        mov r9, gRecoveryFixture
        mov [r9 + 30h], operand
    elseifidni <operation>, <CR4W>
        mov r9, gRecoveryFixture
        mov [r9 + 38h], operand
    elseifidni <operation>, <DR7R>
        mov r9, gRecoveryFixture
        mov operand, [r9 + 40h]
    elseifidni <operation>, <DR7W>
        mov r9, gRecoveryFixture
        mov [r9 + 40h], operand
    elseifidni <operation>, <MSRR>
        mov r9, gRecoveryFixture
        mov r8, [r9 + 0A0h]
        add r9, 46C0h
scan:
        test r8, r8
        jz missing
        cmp [r9], rcx
        je found
        add r9, 10h
        dec r8
        jmp scan
found:
        mov rax, [r9 + 8]
        mov rdx, rax
        shr rdx, 20h
        jmp msrDone
missing:
        mov r9, gRecoveryFixture
        inc qword ptr [r9 + 0D8h]
        mov eax, 0BADh
        mov edx, 0
msrDone:
    elseifidni <operation>, <XCRR>
        mov r9, gRecoveryFixture
        mov rax, [r9 + 0F8h]
        mov rdx, rax
        shr rdx, 20h
    elseifidni <operation>, <MSRW>
        push r8
        push r9
        mov r9, gRecoveryFixture
        inc qword ptr [r9 + 0E8h]
        mov r8d, eax
        shl rdx, 20h
        or r8, rdx
        mov rax, [r9 + 0A0h]
        add r9, 46C0h
scan:
        test rax, rax
        jz missing
        cmp [r9], rcx
        je found
        add r9, 10h
        dec rax
        jmp scan
found:
        mov [r9 + 8], r8
        pop r9
        pop r8
        jmp msrDone
missing:
        mov r9, gRecoveryFixture
        inc qword ptr [r9 + 0D8h]
        pop r9
        pop r8
        jmp fixtureInvalid
msrDone:
    elseifidni <operation>, <SGDT>
        mov r9, gRecoveryFixture
        mov rax, [r9 + 48h]
        mov qword ptr [rsp + 40h], rax
        mov ax, [r9 + 180h]
        mov word ptr [rsp + 48h], ax
    elseifidni <operation>, <SIDT>
        mov r9, gRecoveryFixture
        mov rax, [r9 + 50h]
        mov qword ptr [rsp + 40h], rax
        mov ax, [r9 + 188h]
        mov word ptr [rsp + 48h], ax
    elseifidni <operation>, <LGDT>
        mov r9, gRecoveryFixture
        mov rax, [r11 + 68h]
        mov [r9 + 48h], rax
        movzx eax, word ptr [r11 + 70h]
        mov [r9 + 180h], rax
    elseifidni <operation>, <LIDT>
        mov r9, gRecoveryFixture
        mov rax, [r11 + 78h]
        mov [r9 + 50h], rax
        movzx eax, word ptr [r11 + 80h]
        mov [r9 + 188h], rax
    elseifidni <operation>, <DSR>
        mov r9, gRecoveryFixture
        mov ax, [r9 + 1E0h]
    elseifidni <operation>, <ESR>
        mov r9, gRecoveryFixture
        mov ax, [r9 + 1E8h]
    elseifidni <operation>, <FSR>
        mov r9, gRecoveryFixture
        mov ax, [r9 + 1F0h]
    elseifidni <operation>, <GSR>
        mov r9, gRecoveryFixture
        mov ax, [r9 + 1F8h]
    elseifidni <operation>, <DSW>
        mov r9, gRecoveryFixture
        movzx eax, ax
        mov [r9 + 1E0h], rax
    elseifidni <operation>, <ESW>
        mov r9, gRecoveryFixture
        movzx eax, ax
        mov [r9 + 1E8h], rax
    elseifidni <operation>, <FSW>
        mov r9, gRecoveryFixture
        movzx eax, ax
        mov [r9 + 1F0h], rax
    elseifidni <operation>, <GSW>
        mov r9, gRecoveryFixture
        movzx eax, ax
        mov [r9 + 1F8h], rax
    elseifidni <operation>, <STR>
        mov ax, 40h
    elseifidni <operation>, <SLDT>
        mov ax, 0
    elseifidni <operation>, <CLEAR>
        mov r9, gRecoveryFixture
        inc qword ptr [r9 + 0C0h]
        cmp qword ptr [r9 + 0C0h], 1
        jne clearRecovery
        mov r9, [r9 + 0A8h]
        jmp clearDone
clearRecovery:
        mov r9, [r9 + 0B0h]
clearDone:
        NATIVE_RECOVERY_MOCK_FLAGS
    elseifidni <operation>, <OFF>
        mov r9, gRecoveryFixture
        inc qword ptr [r9 + 0C8h]
        mov r9, [r9 + 0B8h]
        NATIVE_RECOVERY_MOCK_FLAGS
    endif
endm
NATIVE_RECOVERY_SET_XCR macro
    push r8
    push r9
    push rdx
    mov r9, gRecoveryFixture
    inc qword ptr [r9 + 0F0h]
    mov r8d, eax
    shl rdx, 20h
    or r8, rdx
    mov [r9 + 0F8h], r8
    pop rdx
    pop r9
    pop r8
endm
NATIVE_RECOVERY_WRITE_MSR macro
    push r8
    push r9
    push rdx
    mov r9, gRecoveryFixture
    inc qword ptr [r9 + 0E8h]
    mov r8d, eax
    shl rdx, 20h
    or r8, rdx
    mov [r9 + 150h], r8
    pop rdx
    pop r9
    pop r8
    NATIVE_RECOVERY_CPU MSRW, rax
endm
NATIVE_RECOVERY_RESTORE_S macro operand
    NATIVE_RECOVERY_RESTORE_FX operand
endm
NATIVE_RECOVERY_RESTORE_U macro operand
    NATIVE_RECOVERY_RESTORE_FX operand
endm
NATIVE_RECOVERY_RESTORE_FX macro operand
    push r9
    mov rax, [r10 + 100h]
    mov r9, gRecoveryFixture
    mov [r9 + 0E0h], rax
    pop r9
endm
NATIVE_RECOVERY_IRET macro
    mov rcx, gRecoveryFixture
    mov [rcx + 100h], rbx
    mov [rcx + 108h], rbp
    mov [rcx + 110h], rsi
    mov [rcx + 118h], rdi
    mov [rcx + 120h], r12
    mov [rcx + 128h], r13
    mov [rcx + 130h], r14
    mov [rcx + 138h], r15
    mov [rcx + 140h], rax
    mov [rcx + 148h], rsp
    jmp fixtureSuccess
endm
include native_launch_recovery.inc

.data
gRecoveryFixture qword 0
.code
PUBLIC HvTestNativeLaunchRecoveryAsm
HvTestNativeLaunchRecoveryAsm proc frame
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
    mov gRecoveryFixture, rcx
    mov [rcx + 58h], rsp
    mov r12, [rcx + 60h]
    mov r15, [rcx + 70h]
    mov rdi, [rcx + 78h]
    mov r14, [r12 + 78h]
    mov rsp, [rcx + 90h]
    cmp qword ptr [rcx], 0
    je fixtureCommit
    cmp qword ptr [rcx], 1
    je fixtureExit
    cmp qword ptr [rcx], 2
    je fixtureClear
    cmp qword ptr [rcx], 3
    je fixtureTail
    cmp qword ptr [rcx], 5
    je fixtureEnter
    mov rax, [rcx + 68h]
    mov r13, [rcx + 88h]
    add rax, 40h
    NATIVE_LATCH_ROOT_NMI fixtureInvalid, fixtureLatched
fixtureLatched:
    sub rax, 40h
    NATIVE_OBSERVE_LAUNCH_RECOVERY_NMI fixtureOrdinary, fixtureSuccess, fixtureInvalid
fixtureCommit:
    NATIVE_RECOVERY_INITIAL_COMMIT fixtureInvalid
    jmp fixtureSuccess
fixtureEnter:
    NATIVE_RECOVERY_ENTER fixtureInvalid, fixtureLaunchSite, fixtureEarlySite
fixtureMiniGuest:
    mov r14, [r12 + 78h]
    NATIVE_RECOVERY_EXIT_PROOF fixtureInvalid
    NATIVE_RECOVERY_CLEAR_AND_OFF fixtureInvalid
    NATIVE_RECOVERY_NATIVE_TAIL fixtureInvalid, fixtureSuccess
fixtureExit:
    NATIVE_RECOVERY_EXIT_PROOF fixtureInvalid
    jmp fixtureSuccess
fixtureClear:
    NATIVE_RECOVERY_CLEAR_AND_OFF fixtureInvalid
    jmp fixtureSuccess
fixtureTail:
    NATIVE_RECOVERY_NATIVE_TAIL fixtureInvalid, fixtureSuccess
fixtureSuccess:
    mov rcx, gRecoveryFixture
    mov qword ptr [rcx + 8], 1
    jmp fixtureReturn
fixtureOrdinary:
    mov rcx, gRecoveryFixture
    mov qword ptr [rcx + 8], 2
    jmp fixtureReturn
fixtureInvalid:
    mov rcx, gRecoveryFixture
    mov qword ptr [rcx + 8], 0
fixtureReturn:
    mov rsp, [rcx + 58h]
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
HvTestNativeLaunchRecoveryAsm endp
end
