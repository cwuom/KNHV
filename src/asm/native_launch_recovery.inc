NATIVE_RECOVERY_OFFSET equ 1B00h
NATIVE_RECOVERY_SIGNATURE equ 4B4E48564C524331h
NATIVE_RECOVERY_TOKEN equ 0BAD0000000000003h

IFNDEF NATIVE_RECOVERY_CURRENT
NATIVE_RECOVERY_CURRENT macro value, invalid, scratch:=<qword ptr [rsp + 58h]>
    vmptrst scratch
    jc invalid
    jz invalid
    mov value, scratch
endm
NATIVE_RECOVERY_READ macro field, invalid
    mov ecx, field
    vmread rdx, rcx
    jc invalid
    jz invalid
endm
NATIVE_RECOVERY_LOAD macro invalid
    vmptrld qword ptr [r12 + 30h]
    jc invalid
    jz invalid
endm
NATIVE_RECOVERY_PREPARE macro
    mov rcx, r12
    call PrepareNativeLaunchRecoveryVmcs
endm
NATIVE_RECOVERY_LAUNCH macro
    vmlaunch
endm
NATIVE_RECOVERY_CPU macro operation, operand
    ifidni <operation>, <CR0R>
        mov operand, cr0
    elseifidni <operation>, <CR3R>
        mov operand, cr3
    elseifidni <operation>, <CR4R>
        mov operand, cr4
    elseifidni <operation>, <CR0W>
        mov cr0, operand
    elseifidni <operation>, <CR3W>
        mov cr3, operand
    elseifidni <operation>, <CR4W>
        mov cr4, operand
    elseifidni <operation>, <MSRR>
        rdmsr
    elseifidni <operation>, <XCRR>
        xgetbv
    elseifidni <operation>, <MSRW>
        wrmsr
    elseifidni <operation>, <DR7R>
        mov operand, dr7
    elseifidni <operation>, <DR7W>
        mov dr7, operand
    elseifidni <operation>, <SGDT>
        sgdt operand
    elseifidni <operation>, <SIDT>
        sidt operand
    elseifidni <operation>, <LGDT>
        lgdt operand
    elseifidni <operation>, <LIDT>
        lidt operand
    elseifidni <operation>, <STR>
        str ax
    elseifidni <operation>, <SLDT>
        sldt ax
    elseifidni <operation>, <DSR>
        mov ax, ds
    elseifidni <operation>, <ESR>
        mov ax, es
    elseifidni <operation>, <FSR>
        mov ax, fs
    elseifidni <operation>, <GSR>
        mov ax, gs
    elseifidni <operation>, <DSW>
        mov ds, ax
    elseifidni <operation>, <ESW>
        mov es, ax
    elseifidni <operation>, <FSW>
        mov fs, ax
    elseifidni <operation>, <GSW>
        mov gs, ax
    elseifidni <operation>, <CLEAR>
        vmclear operand
    elseifidni <operation>, <OFF>
        vmxoff
    endif
endm
NATIVE_RECOVERY_SET_XCR macro
    xsetbv
endm
NATIVE_RECOVERY_WRITE_MSR macro
    wrmsr
endm
NATIVE_RECOVERY_RESTORE_S macro operand
    xrstors64 operand
endm
NATIVE_RECOVERY_RESTORE_U macro operand
    xrstor64 operand
endm
NATIVE_RECOVERY_RESTORE_FX macro operand
    fxrstor64 operand
endm
NATIVE_RECOVERY_IRET macro
    iretq
endm
ENDIF

; phase changes never erase cancellation and a return requires no cancellation
NATIVE_RECOVERY_PHASE macro before, after, invalid
    mov eax, before
    mov edx, after
    lock cmpxchg qword ptr [r12 + 58h], rdx
    jne invalid
endm
NATIVE_RECOVERY_FLAGS macro
    setc dl
    setz al
    movzx edx, dl
    movzx eax, al
    shl eax, 6
    or eax, edx
endm
NATIVE_RECOVERY_MARK_FAILED macro
    local retryFailure
retryFailure:
    mov rax, [r12 + 58h]
    mov rdx, 100000000h
    and rdx, rax
    or rdx, 14
    lock cmpxchg qword ptr [r12 + 58h], rdx
    jne retryFailure
endm
NATIVE_RECOVERY_MATCH macro left, right, invalid
    mov rdx, right
    cmp left, rdx
    jne invalid
endm

; the fixed identity remains readable even after VMXOFF
NATIVE_RECOVERY_FIXED macro control, invalid
    local reservedLoop
    test control, control
    jz invalid
    test control, 7
    jnz invalid
    NATIVE_RECOVERY_MATCH qword ptr [control], NATIVE_RECOVERY_SIGNATURE, invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 8], 100000280h, invalid
    cmp qword ptr [control + 10h], 0
    je invalid
    cmp qword ptr [control + 38h], 40h
    jae invalid
    mov rdx, [control + 58h]
    shr rdx, 21h
    jnz invalid
    cmp dword ptr [control + 58h], 14
    ja invalid
    mov rdx, [control + 28h]
    test rdx, rdx
    jz invalid
    test edx, 0FFFh
    jnz invalid
    shr rdx, 34h
    jnz invalid
    mov rdx, [control + 30h]
    test rdx, rdx
    jz invalid
    cmp rdx, [control + 28h]
    je invalid
    test edx, 0FFFh
    jnz invalid
    shr rdx, 34h
    jnz invalid
    cmp qword ptr [control + 0B0h], 0
    jne invalid
    cmp qword ptr [control + 138h], 0
    jne invalid
    cmp qword ptr [control + 148h], 0
    jne invalid
    cmp qword ptr [control + 188h], 0
    jne invalid
    mov ecx, 1A0h
reservedLoop:
    cmp qword ptr [control + rcx], 0
    jne invalid
    add ecx, 8
    cmp ecx, 280h
    jb reservedLoop
endm

; bind the recovery owner to the independent attempt and initial entry records
NATIVE_RECOVERY_OWNER macro control, entry, invalid
    NATIVE_RECOVERY_MATCH qword ptr [entry], 4B4E4856454E5452h, invalid
    NATIVE_RECOVERY_MATCH qword ptr [entry + 8], 100000040h, invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 10h], qword ptr [entry + 20h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 28h], qword ptr [entry + 30h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 50h], qword ptr [entry + 38h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [entry + 40h], NATIVE_ROOT_NMI_SIGNATURE, invalid
    NATIVE_RECOVERY_MATCH qword ptr [entry + 48h], 100000040h, invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 10h], qword ptr [entry + 50h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 18h], qword ptr [entry + 58h], invalid
    mov edx, [entry + 60h]
    cmp [control + 38h], rdx
    jne invalid
    lea rdx, [entry + 40h]
    cmp [control + 170h], rdx
    jne invalid
    cmp qword ptr [control + 40h], 0
    je invalid
    cmp qword ptr [control + 48h], 0
    je invalid
    mov r9, [control + 90h]
    test r9, r9
    jz invalid
    test r9b, 3Fh
    jnz invalid
    cmp qword ptr [r9], 2
    jne invalid
    cmp qword ptr [r9 + 0B8h], 0
    jne invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 10h], qword ptr [r9 + 8], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 28h], qword ptr [r9 + 10h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 40h], qword ptr [r9 + 18h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 48h], qword ptr [r9 + 20h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 80h], qword ptr [r9 + 30h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 50h], qword ptr [r9 + 100h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 10h], qword ptr [r9 + 0C8h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 28h], qword ptr [r9 + 0D0h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 20h], qword ptr [r9 + 0D8h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 40h], qword ptr [r9 + 0E0h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 48h], qword ptr [r9 + 0E8h], invalid
    mov edx, [r9 + 0F0h]
    cmp [control + 38h], rdx
    jne invalid
    NATIVE_RECOVERY_MATCH qword ptr [r9 + 118h], control, invalid
    lea rdx, [r9 + 140h]
    cmp [control + 80h], rdx
    jne invalid
    mov r9, [control + 88h]
    lea rdx, [entry + 980h]
    cmp r9, rdx
    jne invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 10h], qword ptr [r9 + 10h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 20h], qword ptr [r9 + 20h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 28h], qword ptr [r9 + 30h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 50h], qword ptr [r9 + 38h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 40h], qword ptr [r9 + 40h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [control + 48h], qword ptr [r9 + 48h], invalid
endm

NATIVE_RECOVERY_MSR_MATCH macro native, index, offset, invalid
    mov ecx, index
    NATIVE_RECOVERY_CPU MSRR, rax
    mov r8d, eax
    shl rdx, 20h
    or r8, rdx
    cmp [native + offset], r8
    jne invalid
endm
NATIVE_RECOVERY_MSR_WRITE macro native, index, offset
    mov rax, [native + offset]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, index
    NATIVE_RECOVERY_CPU MSRW, rax
endm

; only the far body's already-spilled nonvolatiles may be scratch here
NATIVE_RECOVERY_INITIAL_COMMIT macro invalid
    local noCet, noShadow, noUser, noXfd, noPt, selectorsChecked
    mov r14, [rdi + 118h]
    NATIVE_RECOVERY_FIXED r14, invalid
    mov r11, [r14 + 18h]
    add r11, 1000h
    NATIVE_RECOVERY_OWNER r14, r11, invalid
    cmp qword ptr [r14 + 58h], 3
    jne invalid
    cmp qword ptr [r14 + 0F8h], 1
    jne invalid
    cmp qword ptr [r14 + 40h], 0
    je invalid
    cmp qword ptr [r14 + 48h], 0
    je invalid
    NATIVE_RECOVERY_MATCH qword ptr [r14 + 90h], rdi, invalid
    NATIVE_RECOVERY_MATCH qword ptr [r14 + 10h], qword ptr [rdi + 8], invalid
    NATIVE_RECOVERY_MATCH qword ptr [r14 + 28h], qword ptr [rdi + 10h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [r14 + 40h], qword ptr [rdi + 18h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [r14 + 48h], qword ptr [rdi + 20h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [r14 + 80h], qword ptr [rdi + 30h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [rdi + 80h], rsp, invalid
    mov rsi, [r14 + 98h]
    test rsi, rsi
    jz invalid
    test sil, 7
    jnz invalid
    cmp qword ptr [r14 + 178h], 200h
    jne invalid
    NATIVE_RECOVERY_MATCH qword ptr [rsi], qword ptr [r14 + 118h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [rsi + 10h], qword ptr [r14 + 120h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [rsi + 8], qword ptr [r14 + 128h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [rsi + 90h], qword ptr [r14 + 130h], invalid
    cmp qword ptr [rsi + 90h], 1FFh
    ja invalid
    NATIVE_RECOVERY_MATCH qword ptr [rsi + 148h], qword ptr [rdi + 30h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [rsi + 150h], qword ptr [rdi + 60h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [rsi + 158h], qword ptr [rdi + 0C0h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [rsi + 160h], qword ptr [rdi + 40h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [rsi + 168h], qword ptr [rdi + 48h], invalid
    mov r15, [r14 + 170h]
    mov rdx, [r14 + 18h]
    add rdx, 1040h
    cmp r15, rdx
    jne invalid
    NATIVE_RECOVERY_MATCH qword ptr [r15 + 10h], qword ptr [r14 + 10h], invalid
    NATIVE_RECOVERY_MATCH qword ptr [r15 + 18h], qword ptr [r14 + 18h], invalid
    cmp qword ptr [r15 + 28h], 0
    jne invalid
    NATIVE_RECOVERY_CURRENT r8, invalid
    cmp [r14 + 28h], r8
    jne invalid
    NATIVE_RECOVERY_CPU CR0R, rdx
    cmp [rsi + 1A8h], rdx
    jne invalid
    NATIVE_RECOVERY_CPU CR3R, rdx
    cmp [rsi + 8], rdx
    jne invalid
    cmp [r14 + 128h], rdx
    jne invalid
    NATIVE_RECOVERY_CPU CR4R, rdx
    cmp [rsi + 1B0h], rdx
    jne invalid
    NATIVE_RECOVERY_CPU SGDT, fword ptr [rsp + 40h]
    NATIVE_RECOVERY_MATCH qword ptr [rsi + 68h], qword ptr [rsp + 40h], invalid
    mov dx, [rsp + 48h]
    cmp [rsi + 70h], dx
    jne invalid
    NATIVE_RECOVERY_CPU SIDT, fword ptr [rsp + 40h]
    NATIVE_RECOVERY_MATCH qword ptr [rsi + 78h], qword ptr [rsp + 40h], invalid
    mov dx, [rsp + 48h]
    cmp [rsi + 80h], dx
    jne invalid
    NATIVE_RECOVERY_CPU DSR, ax
    cmp [rsi + 88h], ax
    jne invalid
    NATIVE_RECOVERY_CPU ESR, ax
    cmp [rsi + 8Ah], ax
    jne invalid
    NATIVE_RECOVERY_CPU FSR, ax
    cmp [rsi + 8Ch], ax
    jne invalid
    NATIVE_RECOVERY_CPU GSR, ax
    cmp [rsi + 8Eh], ax
    jne invalid
    NATIVE_RECOVERY_CPU STR, ax
    cmp [rsi + 178h], ax
    jne invalid
    NATIVE_RECOVERY_CPU SLDT, ax
    test ax, ax
    jnz invalid
    test qword ptr [rsi + 40h], 2000h
    jnz invalid
    NATIVE_RECOVERY_CPU DR7R, rdx
    test edx, 2000h
    jnz invalid
    cmp [rsi + 40h], rdx
    jne invalid
    NATIVE_RECOVERY_MSR_MATCH rsi, MSR_IA32_EFER, 18h, invalid
    NATIVE_RECOVERY_MSR_MATCH rsi, MSR_IA32_PAT, 20h, invalid
    NATIVE_RECOVERY_MSR_MATCH rsi, MSR_FS_BASE, 28h, invalid
    NATIVE_RECOVERY_MSR_MATCH rsi, MSR_GS_BASE, 30h, invalid
    NATIVE_RECOVERY_MSR_MATCH rsi, MSR_KERNEL_GS_BASE, 38h, invalid
    NATIVE_RECOVERY_MSR_MATCH rsi, MSR_IA32_DEBUGCTL, 48h, invalid
    NATIVE_RECOVERY_MSR_MATCH rsi, MSR_IA32_SYSENTER_CS, 50h, invalid
    NATIVE_RECOVERY_MSR_MATCH rsi, MSR_IA32_SYSENTER_ESP, 58h, invalid
    NATIVE_RECOVERY_MSR_MATCH rsi, MSR_IA32_SYSENTER_EIP, 60h, invalid
    test qword ptr [rsi + 90h], 4
    jz noCet
    NATIVE_RECOVERY_MSR_MATCH rsi, MSR_IA32_S_CET, 98h, invalid
    test r8b, 5
    jnz invalid
noCet:
    test qword ptr [rsi + 90h], 8
    jz noShadow
    NATIVE_RECOVERY_MSR_MATCH rsi, MSR_IA32_INTERRUPT_SSP_TABLE, 0A0h, invalid
    NATIVE_RECOVERY_MSR_MATCH rsi, MSR_IA32_PL0_SSP, 0B0h, invalid
    NATIVE_RECOVERY_MSR_MATCH rsi, MSR_IA32_PL1_SSP, 0B8h, invalid
    NATIVE_RECOVERY_MSR_MATCH rsi, MSR_IA32_PL2_SSP, 0C0h, invalid
    NATIVE_RECOVERY_MSR_MATCH rsi, MSR_IA32_PL3_SSP, 0C8h, invalid
noShadow:
    test qword ptr [rsi + 90h], 18h
    jz noUser
    NATIVE_RECOVERY_MSR_MATCH rsi, MSR_IA32_U_CET, 0A8h, invalid
noUser:
    test qword ptr [rsi + 90h], 20h
    jz noXfd
    NATIVE_RECOVERY_MSR_MATCH rsi, 1C4h, 1D8h, invalid
    test r8, r8
    jnz invalid
    NATIVE_RECOVERY_MSR_MATCH rsi, 1C5h, 1E0h, invalid
noXfd:
    test qword ptr [rsi + 90h], 40h
    jz noPt
    NATIVE_RECOVERY_MSR_MATCH rsi, 570h, 1D0h, invalid
    test r8b, 1
    jnz invalid
noPt:
    cmp qword ptr [rsi + 150h], 0
    je selectorsChecked
    mov ecx, 0
    NATIVE_RECOVERY_CPU XCRR, rax
    mov r8d, eax
    shl rdx, 20h
    or r8, rdx
    mov r9, [rsi + 148h]
    cmp [r9 + CTX_GUEST_XCR0], r8
    jne invalid
    cmp qword ptr [rsi + 158h], 0
    je selectorsChecked
    mov ecx, MSR_IA32_XSS
    NATIVE_RECOVERY_CPU MSRR, rax
    mov r8d, eax
    shl rdx, 20h
    or r8, rdx
    mov r9, [rsi + 148h]
    cmp [r9 + CTX_GUEST_XSS], r8
    jne invalid
selectorsChecked:
    NATIVE_RECOVERY_READ 4012h, invalid
    cmp [rsi + 1B8h], rdx
    jne invalid
    NATIVE_RECOVERY_READ 400Ch, invalid
    cmp [rsi + 1C0h], rdx
    jne invalid
    NATIVE_RECOVERY_READ 400Eh, invalid
    test rdx, rdx
    jnz invalid
    NATIVE_RECOVERY_READ 4010h, invalid
    test rdx, rdx
    jnz invalid
    NATIVE_RECOVERY_READ 4014h, invalid
    test rdx, rdx
    jnz invalid
    cmp qword ptr [r15 + 28h], 0
    jne invalid
    mov eax, 3
    mov edx, 4
    lock cmpxchg qword ptr [r14 + 58h], rdx
    jne invalid
    or qword ptr [r14 + 0F8h], 2
endm

NATIVE_RECOVERY_FIELD_EQ macro field, expected, invalid
    NATIVE_RECOVERY_READ field, invalid
    cmp rdx, expected
    jne invalid
endm

; the prepared page is loaded only after its source owner entered Handling
NATIVE_RECOVERY_ENTER macro invalid, launchSite, earlySite
    NATIVE_RECOVERY_FIXED r12, invalid
    mov r11, [r12 + 18h]
    add r11, 1000h
    NATIVE_RECOVERY_OWNER r12, r11, invalid
    cmp qword ptr [r12 + 0F8h], 3
    jne invalid
    mov r8, [r12 + 150h]
    test r8, r8
    jz invalid
    test r8b, 3
    jnz invalid
    cmp dword ptr [r8], 3
    jne invalid
    mov r8, [r12 + 158h]
    test r8, r8
    jz invalid
    test r8b, 3
    jnz invalid
    cmp dword ptr [r8], 1
    jne invalid
    mov r8, [r12 + 170h]
    cmp qword ptr [r8 + 28h], 0
    jne invalid
    NATIVE_RECOVERY_CURRENT r8, invalid
    cmp r8, [r12 + 28h]
    jne invalid
    NATIVE_RECOVERY_PHASE 5, 6, invalid
    NATIVE_RECOVERY_LOAD invalid
    NATIVE_RECOVERY_PREPARE
    cmp rax, 1
    jne invalid
    NATIVE_RECOVERY_CURRENT r8, invalid
    cmp r8, [r12 + 30h]
    jne invalid
    NATIVE_RECOVERY_PHASE 6, 7, invalid
    mov r8, [r12 + 170h]
    cmp qword ptr [r8 + 28h], 0
    jne invalid
    NATIVE_RECOVERY_PHASE 7, 8, invalid
    or qword ptr [r12 + 0F8h], 4
launchSite::
    NATIVE_RECOVERY_LAUNCH
earlySite::
    NATIVE_RECOVERY_FLAGS
    mov [r12 + 0B8h], rax
    jmp invalid
endm

; R12 is IDTR-derived control and R14 is the unmodified hardware HOST_RSP
NATIVE_RECOVERY_EXIT_PROOF macro invalid
    NATIVE_RECOVERY_FIXED r12, invalid
    mov r11, [r12 + 18h]
    add r11, 1000h
    NATIVE_RECOVERY_OWNER r12, r11, invalid
    cmp qword ptr [r12 + 58h], 8
    jne invalid
    cmp [r12 + 78h], r14
    jne invalid
    NATIVE_RECOVERY_CPU CR3R, rdx
    cmp [r12 + 100h], rdx
    jne invalid
    NATIVE_RECOVERY_CPU CR4R, rdx
    cmp [r12 + 108h], rdx
    jne invalid
    NATIVE_RECOVERY_CURRENT r8, invalid
    cmp [r12 + 30h], r8
    jne invalid
    NATIVE_RECOVERY_READ 4402h, invalid
    mov [r12 + 0C0h], rdx
    cmp rdx, 18
    jne invalid
    NATIVE_RECOVERY_FIELD_EQ 440Ch, 3, invalid
    mov r8, [r12 + 0A8h]
    NATIVE_RECOVERY_FIELD_EQ 681Eh, r8, invalid
    mov r8, [r12 + 68h]
    NATIVE_RECOVERY_FIELD_EQ 681Ch, r8, invalid
    NATIVE_RECOVERY_FIELD_EQ 6820h, 2, invalid
    NATIVE_RECOVERY_FIELD_EQ 4824h, 8, invalid
    NATIVE_RECOVERY_FIELD_EQ 4826h, 0, invalid
    NATIVE_RECOVERY_FIELD_EQ 6822h, 0, invalid
    NATIVE_RECOVERY_FIELD_EQ 4016h, 0, invalid
    NATIVE_RECOVERY_READ 4404h, invalid
    test edx, 80000000h
    jnz invalid
    NATIVE_RECOVERY_READ 4000h, invalid
    and edx, 0FFFFFFE9h
    cmp edx, 8
    jne invalid
    NATIVE_RECOVERY_READ 4002h, invalid
    test edx, 400000h
    jnz invalid
    NATIVE_RECOVERY_READ 4012h, invalid
    test edx, 100000h
    jnz invalid
    NATIVE_RECOVERY_READ 400Ch, invalid
    test edx, 10000000h
    jnz invalid
    NATIVE_RECOVERY_FIELD_EQ 400Eh, 0, invalid
    NATIVE_RECOVERY_FIELD_EQ 4010h, 0, invalid
    NATIVE_RECOVERY_FIELD_EQ 4014h, 0, invalid
    mov r8, [r12 + 170h]
    cmp qword ptr [r8 + 28h], 0
    jne invalid
    mov rdx, [r12 + 48h]
    mov [r12 + 0D8h], rdx
    or qword ptr [r12 + 0F8h], 8
    NATIVE_RECOVERY_PHASE 8, 9, invalid
endm

; every instruction's status is captured before a flag-changing instruction
NATIVE_RECOVERY_CLEAR_AND_OFF macro invalid
    cmp qword ptr [r12 + 0F8h], 0Fh
    jne invalid
    NATIVE_RECOVERY_MATCH qword ptr [r12 + 0D8h], qword ptr [r12 + 48h], invalid
    NATIVE_RECOVERY_PHASE 9, 10, invalid
    mov r8, [r12 + 170h]
    cmp qword ptr [r8 + 28h], 0
    jne invalid
    NATIVE_RECOVERY_CURRENT r8, invalid
    cmp [r12 + 30h], r8
    jne invalid
    NATIVE_RECOVERY_CPU CLEAR, qword ptr [r12 + 28h]
    NATIVE_RECOVERY_FLAGS
    mov [r12 + 0E0h], rax
    test eax, eax
    jnz invalid
    or qword ptr [r12 + 0F8h], 10h
    NATIVE_RECOVERY_CPU CLEAR, qword ptr [r12 + 30h]
    NATIVE_RECOVERY_FLAGS
    mov [r12 + 0E8h], rax
    test eax, eax
    jnz invalid
    or qword ptr [r12 + 0F8h], 20h
    NATIVE_RECOVERY_CPU OFF, rax
    NATIVE_RECOVERY_FLAGS
    mov [r12 + 0F0h], rax
    test eax, eax
    jnz invalid
    or qword ptr [r12 + 0F8h], 40h
    NATIVE_RECOVERY_PHASE 10, 11, invalid
endm

; all code and both packet/control mappings were proven in the source CR3
NATIVE_RECOVERY_NATIVE_TAIL macro invalid, done
    local noCet, noShadow, noUser, noXfd, noPt
    cmp qword ptr [r12 + 58h], 11
    jne invalid
    cmp qword ptr [r12 + 0F8h], 7Fh
    jne invalid
    cmp qword ptr [r12 + 0E0h], 0
    jne invalid
    cmp qword ptr [r12 + 0E8h], 0
    jne invalid
    cmp qword ptr [r12 + 0F0h], 0
    jne invalid
    NATIVE_RECOVERY_MATCH qword ptr [r12 + 0D8h], qword ptr [r12 + 48h], invalid
    mov r11, [r12 + 98h]
    mov r10, [r11 + 148h]
    NATIVE_RESTORE_XSTATE r10, qword ptr [r11 + 150h], qword ptr [r11 + 158h], qword ptr [r11 + 160h], qword ptr [r11 + 168h], NATIVE_RECOVERY_SET_XCR, NATIVE_RECOVERY_WRITE_MSR, NATIVE_RECOVERY_RESTORE_S, NATIVE_RECOVERY_RESTORE_U, NATIVE_RECOVERY_RESTORE_FX
    NATIVE_RECOVERY_CPU LGDT, fword ptr [r11 + 68h]
    mov ax, [r11 + 88h]
    NATIVE_RECOVERY_CPU DSW, ax
    mov ax, [r11 + 8Ah]
    NATIVE_RECOVERY_CPU ESW, ax
    mov ax, [r11 + 8Ch]
    NATIVE_RECOVERY_CPU FSW, ax
    mov ax, [r11 + 8Eh]
    NATIVE_RECOVERY_CPU GSW, ax
    NATIVE_RECOVERY_MSR_WRITE r11, MSR_IA32_EFER, 18h
    NATIVE_RECOVERY_MSR_WRITE r11, MSR_IA32_PAT, 20h
    NATIVE_RECOVERY_MSR_WRITE r11, MSR_FS_BASE, 28h
    NATIVE_RECOVERY_MSR_WRITE r11, MSR_GS_BASE, 30h
    NATIVE_RECOVERY_MSR_WRITE r11, MSR_KERNEL_GS_BASE, 38h
    NATIVE_RECOVERY_MSR_WRITE r11, MSR_IA32_DEBUGCTL, 48h
    NATIVE_RECOVERY_MSR_WRITE r11, MSR_IA32_SYSENTER_CS, 50h
    NATIVE_RECOVERY_MSR_WRITE r11, MSR_IA32_SYSENTER_ESP, 58h
    NATIVE_RECOVERY_MSR_WRITE r11, MSR_IA32_SYSENTER_EIP, 60h
    test qword ptr [r11 + 90h], 4
    jz noCet
    NATIVE_RECOVERY_MSR_WRITE r11, MSR_IA32_S_CET, 98h
noCet:
    test qword ptr [r11 + 90h], 8
    jz noShadow
    NATIVE_RECOVERY_MSR_WRITE r11, MSR_IA32_INTERRUPT_SSP_TABLE, 0A0h
    NATIVE_RECOVERY_MSR_WRITE r11, MSR_IA32_PL0_SSP, 0B0h
    NATIVE_RECOVERY_MSR_WRITE r11, MSR_IA32_PL1_SSP, 0B8h
    NATIVE_RECOVERY_MSR_WRITE r11, MSR_IA32_PL2_SSP, 0C0h
    NATIVE_RECOVERY_MSR_WRITE r11, MSR_IA32_PL3_SSP, 0C8h
noShadow:
    test qword ptr [r11 + 90h], 18h
    jz noUser
    NATIVE_RECOVERY_MSR_WRITE r11, MSR_IA32_U_CET, 0A8h
noUser:
    test qword ptr [r11 + 90h], 20h
    jz noXfd
    NATIVE_RECOVERY_MSR_WRITE r11, 1C4h, 1D8h
    NATIVE_RECOVERY_MSR_WRITE r11, 1C5h, 1E0h
noXfd:
    test qword ptr [r11 + 90h], 40h
    jz noPt
    NATIVE_RECOVERY_MSR_WRITE r11, 570h, 1D0h
noPt:
    mov rdx, [r11 + 40h]
    NATIVE_RECOVERY_CPU DR7W, rdx
    NATIVE_RECOVERY_CPU LIDT, fword ptr [r11 + 78h]
    mov rax, [r11]
    NATIVE_RECOVERY_CPU CR0W, rax
    NATIVE_RECOVERY_CPU CR0R, rdx
    cmp rdx, [r11]
    jne invalid
    mov rax, [r11 + 10h]
    btc rax, 7
    NATIVE_RECOVERY_CPU CR4W, rax
    or qword ptr [r12 + 0F8h], 80h
    mov rax, [r11 + 8]
    NATIVE_RECOVERY_CPU CR3W, rax
    NATIVE_RECOVERY_CPU CR3R, rdx
    cmp rdx, [r11 + 8]
    jne invalid
    mov rax, [r11 + 10h]
    NATIVE_RECOVERY_CPU CR4W, rax
    NATIVE_RECOVERY_CPU CR4R, rdx
    cmp rdx, [r11 + 10h]
    jne invalid
    or qword ptr [r12 + 0F8h], 100h
    mov rax, NATIVE_RECOVERY_TOKEN
    mov [r12 + 160h], rax
    mov [r12 + 140h], rax
    NATIVE_RECOVERY_PHASE 11, 12, invalid
    lea rsp, [r11 + 180h]
    mov rbx, [r11 + 110h]
    mov rbp, [r11 + 108h]
    mov rsi, [r11 + 118h]
    mov rdi, [r11 + 120h]
    mov r12, [r11 + 128h]
    mov r13, [r11 + 130h]
    mov r14, [r11 + 138h]
    mov r15, [r11 + 140h]
    mov rax, NATIVE_RECOVERY_TOKEN
    NATIVE_RECOVERY_IRET
    jmp done
endm

; RAX is entry control and R13 remains the real five-slot NMI frame
NATIVE_OBSERVE_LAUNCH_RECOVERY_NMI macro normal, handled, invalid
    local ordinary, failed, allowedCurrent, originalCurrent, stackReady, latch
    push r12
    lea r12, [rax + NATIVE_RECOVERY_OFFSET - 1000h]
    NATIVE_RECOVERY_FIXED r12, failed
    mov r10, [r12 + 58h]
    cmp r10d, 5
    jb ordinary
    test qword ptr [r12 + 0F8h], 40h
    jnz failed
    cmp r10d, 11
    jae failed
    NATIVE_RECOVERY_OWNER r12, rax, failed
    NATIVE_RECOVERY_MATCH qword ptr [r12 + 10h], qword ptr [rax + 20h], failed
    lea rdx, [rax - 1000h]
    cmp [r12 + 18h], rdx
    jne failed
    lea rdx, [rax + 40h]
    cmp [r12 + 170h], rdx
    jne failed
    NATIVE_RECOVERY_MATCH qword ptr [r12 + 10h], qword ptr [rax + 50h], failed
    NATIVE_RECOVERY_MATCH qword ptr [r12 + 18h], qword ptr [rax + 58h], failed
    test byte ptr [r13 + 8], 3
    jnz failed
    mov rdx, [r13 + 18h]
    cmp rdx, [r12 + 110h]
    jb failed
    cmp rdx, [r12 + 20h]
    jbe stackReady
    cmp rdx, [r12 + 190h]
    jb failed
    cmp rdx, [r12 + 78h]
    ja failed
stackReady:
    NATIVE_RECOVERY_CURRENT r8, failed, qword ptr [rsp + 8]
    cmp r10d, 5
    je originalCurrent
    cmp r10d, 6
    je allowedCurrent
    cmp r8, [r12 + 30h]
    jne failed
    jmp latch
allowedCurrent:
    cmp r8, [r12 + 30h]
    je latch
originalCurrent:
    cmp r8, [r12 + 28h]
    jne failed
latch:
    mov rdx, 100000000h
    lock or qword ptr [r12 + 58h], rdx
    pop r12
    jmp handled
ordinary:
    pop r12
    jmp normal
failed:
    pop r12
    jmp invalid
endm
