NATIVE_HANDOFF_AFTER_IMAGE equ 018h
NATIVE_HANDOFF_SIGNATURE equ 031303030464F484Eh
NATIVE_HANDOFF_ATTEMPT equ 008h
NATIVE_HANDOFF_FRAME equ 018h
NATIVE_HANDOFF_RAW_CR4 equ 030h
NATIVE_HANDOFF_MASK equ 038h
NATIVE_HANDOFF_SHADOW equ 040h
NATIVE_HANDOFF_TARGET_CR4 equ 048h
NATIVE_HANDOFF_COMPLETED equ 050h
NATIVE_HANDOFF_FLAGS equ 058h
NATIVE_HANDOFF_APPLIED_CR4 equ 060h
NATIVE_HANDOFF_PHASE equ 06Ch
NATIVE_HANDOFF_SEALED equ 3
NATIVE_HANDOFF_OFF equ 4
NATIVE_HANDOFF_RESTORED equ 5
NATIVE_HANDOFF_FAILED equ 7

NATIVE_LOAD_SEALED_HANDOFF macro record, attempt, context, invalid
    mov rax, NATIVE_HANDOFF_SIGNATURE
    cmp [record], rax
    jne invalid
    cmp dword ptr [record + NATIVE_HANDOFF_PHASE], NATIVE_HANDOFF_SEALED
    jne invalid
    mov attempt, [record + NATIVE_HANDOFF_ATTEMPT]
    test attempt, attempt
    jz invalid
    cmp qword ptr [record + NATIVE_HANDOFF_COMPLETED], 0
    jne invalid
    cmp qword ptr [record + NATIVE_HANDOFF_FLAGS], 0
    jne invalid
    cmp [record + NATIVE_HANDOFF_FRAME], context
    jne invalid
    mov rax, [record + NATIVE_HANDOFF_TARGET_CR4]
endm

NATIVE_FAIL_HANDOFF macro record
    mov dword ptr [record + NATIVE_HANDOFF_PHASE], NATIVE_HANDOFF_FAILED
endm

NATIVE_RECORD_CR4_RESTORE macro record, attempt, actual, expected, failed
    cmp actual, expected
    jne failed
    cmp [record + NATIVE_HANDOFF_TARGET_CR4], expected
    jne failed
    cmp dword ptr [record + NATIVE_HANDOFF_PHASE], NATIVE_HANDOFF_OFF
    jne failed
    cmp [record + NATIVE_HANDOFF_ATTEMPT], attempt
    jne failed
    cmp [record + NATIVE_HANDOFF_COMPLETED], attempt
    jne failed
    mov [record + NATIVE_HANDOFF_APPLIED_CR4], actual
    mov dword ptr [record + NATIVE_HANDOFF_PHASE], NATIVE_HANDOFF_RESTORED
endm

NATIVE_RECORD_VMXOFF macro record, attempt, vmx_failed, receipt_failed
    jc vmx_failed
    jz vmx_failed
    pushfq
    pop rax
    mov rdx, NATIVE_HANDOFF_SIGNATURE
    cmp [record], rdx
    jne receipt_failed
    cmp [record + NATIVE_HANDOFF_ATTEMPT], attempt
    jne receipt_failed
    cmp dword ptr [record + NATIVE_HANDOFF_PHASE], NATIVE_HANDOFF_SEALED
    jne receipt_failed
    cmp qword ptr [record + NATIVE_HANDOFF_COMPLETED], 0
    jne receipt_failed
    mov [record + NATIVE_HANDOFF_FLAGS], rax
    mov [record + NATIVE_HANDOFF_COMPLETED], attempt
    mov dword ptr [record + NATIVE_HANDOFF_PHASE], NATIVE_HANDOFF_OFF
endm
