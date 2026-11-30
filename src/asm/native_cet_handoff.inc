; the writer consumes ECX and EDX:EAX while preserving the frame and restore pointers
NATIVE_RESTORE_CET_MSRS macro frame, enabled, writer
    local done
    cmp enabled, 0
    je done
    mov ecx, MSR_IA32_S_CET
    mov rax, [frame + CTX_GUEST_S_CET]
    mov rdx, rax
    shr rdx, 20h
    writer
    ; live SSP is separate from the guest's pass-through IA32_PL0_SSP
    mov ecx, MSR_IA32_INTERRUPT_SSP_TABLE
    mov rax, [frame + CTX_GUEST_INTR_SSP_TABLE]
    mov rdx, rax
    shr rdx, 20h
    writer
done:
endm
