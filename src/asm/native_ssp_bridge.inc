; operation backends are substituted by the executable user-mode fixture
IFNDEF NATIVE_SSP_READ_CURRENT
NATIVE_SSP_READ_CURRENT macro value, invalid
    vmptrst qword ptr [rsp + 8]
    jc invalid
    jz invalid
    mov value, [rsp + 8]
endm
NATIVE_SSP_READ_FIELD macro field, value, invalid
    mov ecx, field
    vmread value, rcx
    jc invalid
    jz invalid
endm
NATIVE_SSP_CLEAR macro control, flags
    vmclear qword ptr [control + 28h]
    pushfq
    pop flags
endm
ENDIF

; fixed bindings are valid even before the first transaction publishes a source
; RAX remains entry control and R10 becomes its IDTR-derived bridge
NATIVE_SSP_BIND_ENTRY macro invalid
    test rax, rax
    jz invalid
    test al, 7
    jnz invalid
    mov rdx, 4B4E4856454E5452h
    cmp [rax], rdx
    jne invalid
    mov rdx, 100000040h
    cmp [rax + 8], rdx
    jne invalid
    lea r10, [rax + 380h]
    mov rdx, 4B4E535342524731h
    cmp [r10], rdx
    jne invalid
    mov rdx, 100000600h
    cmp [r10 + 8], rdx
    jne invalid
    mov rdx, [rax + 20h]
    test rdx, rdx
    jz invalid
    test dl, 7
    jnz invalid
    cmp [r10 + 10h], rdx
    jne invalid
    cmp [rax + 50h], rdx
    jne invalid
    cmp [rax + 90h], rdx
    jne invalid
    lea rcx, [rax - 1000h]
    cmp [r10 + 18h], rcx
    jne invalid
    cmp [rax + 58h], rcx
    jne invalid
    cmp [rax + 98h], rcx
    jne invalid
    mov rdx, 4B4E48564E4D4931h
    cmp [rax + 40h], rdx
    jne invalid
    mov rdx, 100000040h
    cmp [rax + 48h], rdx
    jne invalid
    mov rdx, 4B4E48564E4D4944h
    cmp [rax + 80h], rdx
    jne invalid
    mov rdx, 100000080h
    cmp [rax + 88h], rdx
    jne invalid
    mov ecx, [rax + 60h]
    cmp ecx, 1000h
    jae invalid
    cmp [rax + 0B0h], ecx
    jne invalid
    cmp [r10 + 38h], ecx
    jne invalid
    cmp dword ptr [rax + 64h], 0
    jne invalid
    cmp qword ptr [rax + 68h], 1
    ja invalid
    cmp qword ptr [rax + 78h], 0
    jne invalid
    mov rdx, [rax + 30h]
    test rdx, rdx
    jz invalid
    test edx, 0FFFh
    jnz invalid
    cmp [r10 + 28h], rdx
    jne invalid
    cmp [rax + 0A0h], rdx
    jne invalid
    shr rdx, 34h
    jnz invalid
endm

; active transactions bind the frozen unload identity to the current CPU/VMCS
NATIVE_SSP_BIND_TRANSACTION macro invalid
    cmp qword ptr [rax + 10h], 0
    jne invalid
    cmp qword ptr [rax + 18h], 0
    jne invalid
    mov rdx, [r10 + 28h]
    cmp [rax + 28h], rdx
    jne invalid
    mov rdx, [r10 + 20h]
    test rdx, rdx
    jz invalid
    test dl, 3Fh
    jnz invalid
    cmp [rax + 0A8h], rdx
    jne invalid
    cmp [r10 + 110h], rdx
    jne invalid
    mov rdx, [r10 + 10h]
    cmp [r10 + 100h], rdx
    jne invalid
    mov rdx, [r10 + 28h]
    cmp [r10 + 108h], rdx
    jne invalid
    mov rdx, [rax + 38h]
    cmp [r10 + 40h], rdx
    jne invalid
    cmp [r10 + 118h], rdx
    jne invalid
    mov ecx, [r10 + 38h]
    cmp [r10 + 120h], ecx
    jne invalid
    cmp dword ptr [r10 + 124h], 18
    jne invalid
    mov ecx, [r10 + 128h]
    cmp [r10 + 0F0h], rcx
    jne invalid
    cmp qword ptr [r10 + 48h], 0
    je invalid
    cmp dword ptr [r10 + 34h], 1
    ja invalid
    NATIVE_SSP_READ_CURRENT r8, invalid
    cmp r8, [r10 + 28h]
    jne invalid
endm

; transaction arguments are distinct nonvolatile registers, normally R12/R15/R14
; RAX, RCX, RDX and R8-R11 are scratch; RSP and nonvolatile registers survive
NATIVE_SSP_CHECK_ARGUMENTS macro control, context, attempt, invalid
    lea rax, [control - 380h]
    NATIVE_SSP_BIND_ENTRY invalid
    NATIVE_SSP_BIND_TRANSACTION invalid
    cmp [control + 20h], context
    jne invalid
    cmp [control + 48h], attempt
    jne invalid
endm

; the C++ adapter publishes this receipt only after every programmed readback
NATIVE_SSP_CHECK_PROGRAM macro control, invalid
    cmp dword ptr [control + 3Ch], 1
    jne invalid
    cmp dword ptr [control + 190h], 28
    jne invalid
    cmp qword ptr [control + 80h], 0FFFFFFFh
    jne invalid
    cmp qword ptr [control + 88h], 0FFFFFFFh
    jne invalid
    cmp qword ptr [control + 98h], 0FFFFFFFh
    jne invalid
endm

NATIVE_SSP_ARM_COMMIT macro control, context, attempt, cancel
    NATIVE_SSP_CHECK_ARGUMENTS control, context, attempt, cancel
    cmp [control + 50h], rsp
    jne cancel
    NATIVE_SSP_CHECK_PROGRAM control, cancel
    mov r11, rax
    mov eax, 1
    mov edx, 2
    lock cmpxchg qword ptr [control + 30h], rdx
    jne cancel
    ; a later NMI redirects the interrupted RIP, including the VMRESUME itself
    cmp qword ptr [r11 + 68h], 0
    jne cancel
endm

NATIVE_SSP_EXPECT_FIELD macro field, expected, invalid
    NATIVE_SSP_READ_FIELD field, rdx, invalid
    cmp rdx, expected
    jne invalid
endm

NATIVE_SSP_CONFIRM_EXIT macro control, context, attempt, lateFailed, invalid
    ; failed entry does not authenticate saved guest fields from a previous exit
    NATIVE_SSP_READ_FIELD 4402h, rdx, invalid
    mov [control + 0A0h], rdx
    bt rdx, 31
    jc lateFailed
    cmp rdx, 18
    jne invalid
    NATIVE_SSP_CHECK_ARGUMENTS control, context, attempt, invalid
    cmp [control + 58h], rsp
    jne invalid
    NATIVE_SSP_CHECK_PROGRAM control, invalid
    mov eax, 2
    mov edx, 5
    lock cmpxchg qword ptr [control + 30h], rdx
    jne invalid
    NATIVE_SSP_READ_FIELD 681Eh, rdx, invalid
    mov [control + 0A8h], rdx
    cmp rdx, [control + 68h]
    jne invalid
    NATIVE_SSP_READ_FIELD 681Ch, rdx, invalid
    mov [control + 0B0h], rdx
    cmp rdx, [control + 70h]
    jne invalid
    NATIVE_SSP_READ_FIELD 682Ah, rdx, invalid
    mov [control + 0B8h], rdx
    cmp rdx, [control + 60h]
    jne invalid
    NATIVE_SSP_READ_FIELD 4824h, rdx, invalid
    mov [control + 0C0h], rdx
    cmp rdx, 8
    jne invalid
    NATIVE_SSP_READ_FIELD 4000h, rdx, invalid
    ; bits 1, 2 and 4 are architecturally ignored pin-control bits
    and rdx, NOT 16h
    cmp rdx, 8
    jne invalid
    NATIVE_SSP_READ_FIELD 4002h, rdx, invalid
    test rdx, 400000h
    jnz invalid
    NATIVE_SSP_READ_FIELD 4012h, rdx, invalid
    test rdx, 100000h
    jz invalid
    NATIVE_SSP_READ_FIELD 400Ch, rdx, invalid
    test rdx, 10000000h
    jnz invalid
    NATIVE_SSP_EXPECT_FIELD 6828h, 0, invalid
    NATIVE_SSP_EXPECT_FIELD 682Ch, 0, invalid
    NATIVE_SSP_EXPECT_FIELD 4016h, 0, invalid
    NATIVE_SSP_EXPECT_FIELD 4826h, 0, invalid
    NATIVE_SSP_EXPECT_FIELD 6822h, 0, invalid
    NATIVE_SSP_EXPECT_FIELD 6820h, 2, invalid
    NATIVE_SSP_READ_FIELD 4404h, rdx, invalid
    bt rdx, 31
    jc invalid
    mov eax, 5
    mov edx, 6
    lock cmpxchg qword ptr [control + 30h], rdx
    jne invalid
endm

NATIVE_SSP_CLEAR_CURRENT macro control, context, attempt, invalid
    local currentFailed, clearFailed
    NATIVE_SSP_CHECK_ARGUMENTS control, context, attempt, invalid
    cmp qword ptr [control + 30h], 6
    jne invalid
    mov r11, [control + 0F8h]
    test r11, r11
    jz invalid
    test r11b, 3
    jnz invalid
    mov r9, [control + 198h]
    test r9, r9
    jz invalid
    test r9b, 7
    jnz invalid
    mov eax, 1
    mov edx, 2
    lock cmpxchg dword ptr [r11], edx
    jne invalid
    ; VMCLEAR is permitted only after the ownership transition and fresh VMPTRST
    NATIVE_SSP_READ_CURRENT r8, currentFailed
    cmp r8, [control + 28h]
    jne currentFailed
    NATIVE_SSP_CLEAR control, r8
    mov [r9], r8
    test r8, 41h
    jnz clearFailed
    mov dword ptr [r11], 0
    jmp @F
currentFailed:
    ; no VMCLEAR ran, so record an explicit unknown failure instead of old success
    mov qword ptr [r9], 1
clearFailed:
    mov dword ptr [r11], 3
    jmp invalid
@@:
endm

; RAX and R13 survive; the ISR's outer save restores all scratch GPRs
NATIVE_OBSERVE_SSP_BRIDGE_NMI macro normal, handled, invalid, commitBegin, earlyFailBegin, earlyFailEnd, hostBegin, hostEnd, cancelPre, cancelEarly
    local active, cancelOnly, commitRange, earlyRange, hostRange
    NATIVE_SSP_BIND_ENTRY invalid
    cmp qword ptr [r10 + 30h], 0
    jne active
    jmp normal
active:
    NATIVE_SSP_BIND_TRANSACTION invalid
    test byte ptr [r13 + 8], 3
    jnz invalid
    mov ecx, [r10 + 30h]
    cmp ecx, 1
    je cancelOnly
    cmp ecx, 3
    je cancelOnly
    cmp ecx, 4
    je cancelOnly
    cmp ecx, 2
    jne invalid
    mov rdx, [r13]
    lea rcx, commitBegin
    cmp rdx, rcx
    jb hostRange
    lea rcx, earlyFailBegin
    cmp rdx, rcx
    jb commitRange
    lea rcx, earlyFailEnd
    cmp rdx, rcx
    jb earlyRange
hostRange:
    lea rcx, hostBegin
    cmp rdx, rcx
    jb invalid
    lea rcx, hostEnd
    cmp rdx, rcx
    jae invalid
    mov rdx, [r13 + 18h]
    cmp rdx, [r10 + 58h]
    jne invalid
    jmp cancelOnly
commitRange:
    mov rdx, [r13 + 18h]
    cmp rdx, [r10 + 50h]
    jne invalid
    lea rdx, cancelPre
    mov [r13], rdx
    jmp cancelOnly
earlyRange:
    mov rdx, [r13 + 18h]
    cmp rdx, [r10 + 50h]
    jne invalid
    mov rdx, [r13 + 10h]
    and edx, 41h
    test edx, edx
    jz invalid
    cmp edx, 41h
    je invalid
    mov [r10 + 78h], rdx
    lea rdx, cancelEarly
    mov [r13], rdx
cancelOnly:
    mov rdx, 100000000h
    lock or qword ptr [r10 + 30h], rdx
    jmp handled
endm
