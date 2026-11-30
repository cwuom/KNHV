NATIVE_ROOT_NMI_OFFSET equ 1040h
NATIVE_ROOT_NMI_SIGNATURE equ 04B4E48564E4D4931h

NATIVE_SAVE_ROOT_NMI_GPRS macro
    push rax
    push rcx
    push rdx
    push rbx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
endm

NATIVE_RESTORE_ROOT_NMI_GPRS macro
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    pop rdx
    pop rcx
    pop rax
endm

NATIVE_LATCH_ROOT_NMI macro rejected, accepted
    local invalidRecord
    push rax
    push rcx
    test rax, rax
    jz invalidRecord
    test al, 7
    jnz invalidRecord
    mov rcx, NATIVE_ROOT_NMI_SIGNATURE
    cmp [rax], rcx
    jne invalidRecord
    cmp dword ptr [rax + 08h], 40h
    jne invalidRecord
    cmp dword ptr [rax + 0Ch], 1
    jne invalidRecord
    mov rcx, [rax + 10h]
    test rcx, rcx
    jz invalidRecord
    test cl, 7
    jnz invalidRecord
    lea rcx, [rax - NATIVE_ROOT_NMI_OFFSET]
    cmp [rax + 18h], rcx
    jne invalidRecord
    cmp dword ptr [rax + 20h], 1000h
    jae invalidRecord
    cmp dword ptr [rax + 24h], 0
    jne invalidRecord
    cmp qword ptr [rax + 28h], 1
    ja invalidRecord
    cmp qword ptr [rax + 38h], 0
    jne invalidRecord
    ; pending remains independent of the wrapping diagnostic counter
    lock or qword ptr [rax + 28h], 1
    lock inc qword ptr [rax + 30h]
    pop rcx
    pop rax
    jmp accepted
invalidRecord:
    pop rcx
    pop rax
    jmp rejected
endm

; these operations are replaced by checked memory backends in user-mode tests
IFNDEF NATIVE_NMI_READ
NATIVE_NMI_READ macro field, value, invalid
    vmread value, field
    jc invalid
    jz invalid
endm
NATIVE_NMI_WRITE macro field, value, invalid
    vmwrite field, value
    jc invalid
    jz invalid
endm
ENDIF

; RAX is entry control, R8 is checked current, and frame remains unchanged
; only RCX, RDX and R9-R11 are scratch, so the ISR can keep its frame in R12
NATIVE_ARM_ROOT_NMI macro invalid, done, frame:=<rsp>
    local pinReady, armedReady, writeReady
    cmp qword ptr [rax + NATIVE_ENTRY_PHASE], 0
    jne done
    lea r10, [rax + 40h]
    cmp qword ptr [r10 + 28h], 0
    je done
    cmp qword ptr [r10 + 28h], 1
    jne invalid
    NATIVE_VALIDATE_ENTRY invalid
    cmp qword ptr [rax + NATIVE_ENTRY_ACTION], 0
    jne invalid
    cmp r8, [rax + NATIVE_ENTRY_ORIGINAL]
    jne invalid
    mov rdx, NATIVE_ROOT_NMI_SIGNATURE
    cmp [r10], rdx
    jne invalid
    mov rdx, 100000040h
    cmp [r10 + 08h], rdx
    jne invalid
    mov rdx, [rax + NATIVE_ENTRY_OWNER]
    cmp [r10 + 10h], rdx
    jne invalid
    lea rdx, [rax - NATIVE_ENTRY_OFFSET]
    cmp [r10 + 18h], rdx
    jne invalid
    cmp dword ptr [r10 + 20h], 1000h
    jae invalid
    cmp dword ptr [r10 + 24h], 0
    jne invalid
    cmp qword ptr [r10 + 38h], 0
    jne invalid
    lea r9, [rax + 80h]
    mov rdx, 04B4E48564E4D4944h
    cmp [r9], rdx
    jne invalid
    mov rdx, 100000080h
    cmp [r9 + 08h], rdx
    jne invalid
    mov rdx, [rax + NATIVE_ENTRY_OWNER]
    cmp [r9 + 10h], rdx
    jne invalid
    lea rdx, [rax - NATIVE_ENTRY_OFFSET]
    cmp [r9 + 18h], rdx
    jne invalid
    cmp [r9 + 20h], r8
    jne invalid
    cmp [r9 + 28h], frame
    jne invalid
    test qword ptr [r9 + 28h], 3Fh
    jnz invalid
    cmp qword ptr [r9 + 28h], 0
    je invalid
    mov edx, [r10 + 20h]
    cmp [r9 + 30h], edx
    jne invalid
    cmp dword ptr [r9 + 34h], 2
    ja invalid
    cmp dword ptr [r9 + 34h], 0
    jne armedReady
    cmp qword ptr [r9 + 50h], 0
    jne invalid
    jmp pinReady
armedReady:
    mov rdx, [rax + NATIVE_ENTRY_SEQUENCE]
    cmp [r9 + 38h], rdx
    jne invalid
    cmp qword ptr [r9 + 40h], 0
    je invalid
    mov rdx, [r9 + 50h]
    test rdx, rdx
    jz invalid
    cmp rdx, [r9 + 48h]
    ja invalid
pinReady:
    cmp qword ptr [r9 + 68h], 1
    jne invalid
    mov rdx, [r9 + 58h]
    test edx, NOT 3Eh
    jnz invalid
    mov ecx, edx
    shr rdx, 20h
    not edx
    test ecx, edx
    jnz invalid
    not edx
    and edx, 28h
    cmp edx, 28h
    jne invalid
    test dword ptr [r9 + 60h], 400000h
    jnz invalid
    test dword ptr [r9 + 64h], 400000h
    jz invalid
    cmp qword ptr [r9 + 70h], 1
    ja invalid
    cmp qword ptr [r9 + 78h], 0
    jne invalid
    mov qword ptr [r9 + 70h], 1
    mov ecx, 4000h
    NATIVE_NMI_READ rcx, rdx, invalid
    and rdx, NOT 16h
    cmp rdx, 28h
    jne invalid
    mov ecx, 4002h
    NATIVE_NMI_READ rcx, rdx, invalid
    mov r11, rdx
    shr rdx, 20h
    jnz invalid
    test r11d, 400000h
    jnz done
    or r11d, 400000h
    mov rdx, r11
    NATIVE_NMI_WRITE rcx, rdx, invalid
    NATIVE_NMI_READ rcx, rdx, invalid
    cmp rdx, r11
    jne invalid
    jmp done
endm

; R13 identifies the hardware RIP, CS, RFLAGS, oldRSP and SS slots
NATIVE_CHECK_LATE_NMI macro outside, invalid, dispatchBegin, dispatchEnd, resumeBegin, resumeEnd, launchBegin, launchEnd
    local inRange, resumeRange, launchRange
    mov rdx, [r13]
    lea rcx, dispatchBegin
    cmp rdx, rcx
    jb resumeRange
    lea rcx, dispatchEnd
    cmp rdx, rcx
    jb inRange
resumeRange:
    lea rcx, resumeBegin
    cmp rdx, rcx
    jb launchRange
    lea rcx, resumeEnd
    cmp rdx, rcx
    jb inRange
launchRange:
    lea rcx, launchBegin
    cmp rdx, rcx
    jb outside
    lea rcx, launchEnd
    cmp rdx, rcx
    jae outside
inRange:
    test byte ptr [r13 + 08h], 3
    jnz invalid
    cmp qword ptr [rax + NATIVE_ENTRY_PHASE], 1
    ja outside
    mov rdx, 04B4E48564E4D4944h
    cmp [rax + 80h], rdx
    jne invalid
    mov r12, [r13 + 18h]
    cmp [rax + 0A8h], r12
    jne invalid
endm
