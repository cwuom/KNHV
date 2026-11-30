; save clobbers rax, rcx, rdx, r8, r9, r14, r15 and flags
; instruction substitutions preserve the frame and all other live registers
NATIVE_SAVE_XSTATE macro frame, mode, xsaves, fixed_xss, get_xcr, set_xcr, read_msr, write_msr, save_s, save_u, save_fx
    local saveStandard, saveLegacy, saved
    cmp mode, XSTATE_SAVE_FXSAVE
    je saveLegacy
    xor ecx, ecx
    get_xcr
    mov r8d, eax
    mov r9d, edx
    mov rdx, r9
    shl rdx, 20h
    or r8, rdx
    mov [frame + CTX_GUEST_XCR0], r8
    mov rax, [frame + HOST_XCR0_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, 0
    set_xcr
    cmp xsaves, 0
    je saveStandard
    mov ecx, MSR_IA32_XSS
    read_msr
    mov r8d, eax
    mov r9d, edx
    mov rdx, r9
    shl rdx, 20h
    or r8, rdx
    mov [frame + CTX_GUEST_XSS], r8
    ; a fixed mask preserves disabled guest components and compacted offsets
    mov r15, fixed_xss
    mov r14, r15
    shr r14, 20h
    mov eax, r15d
    mov edx, r14d
    mov ecx, MSR_IA32_XSS
    write_msr
    mov rax, [frame + HOST_XCR0_FRAME_SLOT]
    or rax, r15
    mov rdx, rax
    shr rdx, 20h
    save_s [frame]
    jmp saved
saveStandard:
    mov qword ptr [frame + CTX_GUEST_XSS], 0
    mov rax, [frame + HOST_XCR0_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    save_u [frame]
    jmp saved
saveLegacy:
    mov qword ptr [frame + CTX_GUEST_XCR0], 0
    mov qword ptr [frame + CTX_GUEST_XSS], 0
    save_fx [frame]
saved:
endm

; restore only the selectors before compiler-generated root code runs
; clobbers rax, rcx, rdx and flags
NATIVE_RESTORE_HOST_XSTATE_SELECTORS macro frame, mode, xsaves, set_xcr, write_msr
    local done
    cmp mode, XSTATE_SAVE_FXSAVE
    je done
    mov rax, [frame + HOST_XCR0_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, 0
    set_xcr
    cmp xsaves, 0
    je done
    mov rax, [frame + HOST_XSS_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_IA32_XSS
    write_msr
done:
endm

; normal and native tails consume the same fixed image before installing G
; clobbers rax, rcx, rdx, r14, r15 and flags, preserving r8, r9 and r10
NATIVE_RESTORE_XSTATE macro frame, mode, xsaves, fixed_xss, set_xcr, write_msr, restore_s, restore_u, restore_fx
    local restoreStandard, restoreLegacy, restored
    cmp mode, XSTATE_SAVE_FXSAVE
    je restoreLegacy
    mov rax, [frame + HOST_XCR0_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, 0
    set_xcr
    cmp xsaves, 0
    je restoreStandard
    mov r15, fixed_xss
    mov r14, r15
    shr r14, 20h
    mov eax, r15d
    mov edx, r14d
    mov ecx, MSR_IA32_XSS
    write_msr
    mov rax, [frame + HOST_XCR0_FRAME_SLOT]
    or rax, r15
    mov rdx, rax
    shr rdx, 20h
    restore_s [frame]
    mov rax, [frame + CTX_GUEST_XSS]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_IA32_XSS
    write_msr
    mov rax, [frame + CTX_GUEST_XCR0]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, 0
    set_xcr
    jmp restored
restoreStandard:
    mov rax, [frame + HOST_XCR0_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    restore_u [frame]
    mov rax, [frame + CTX_GUEST_XCR0]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, 0
    set_xcr
    jmp restored
restoreLegacy:
    restore_fx [frame]
restored:
endm
