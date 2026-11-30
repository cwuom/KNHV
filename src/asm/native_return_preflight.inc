; the caller authenticates the unload arguments before entering this stack-free prefix
NATIVE_RETURN_PREFLIGHT macro instructionLabel, continuationLabel, rejected, invokeOp:=<vmcall>, invalidatePage:=<invlpg>
    local prepared, skipPage0, skipPage1, skipPage2, skipPage3
    mov edx, 0DEADBEF0h
instructionLabel::
    invokeOp
continuationLabel::
    cmp rax, 1
    je prepared
    mov eax, 0
    jmp rejected
prepared:
    test r10, r10
    jz skipPage0
    invalidatePage [r10]
skipPage0:
    test r11, r11
    jz skipPage1
    invalidatePage [r11]
skipPage1:
    test r8, r8
    jz skipPage2
    invalidatePage [r8]
skipPage2:
    test r9, r9
    jz skipPage3
    invalidatePage [r9]
skipPage3:
    mov edx, 0DEADBEEFh
    mov r8d, 0
    mov r9d, 0
endm
