; the caller has validated the kick binding and the actual current VMCS02
NATIVE_ARM_NMI_ACK macro invalid, done, frame
    local pinReady
    cmp qword ptr [rax + NATIVE_ENTRY_ACTION], 2
    jne invalid
    cmp dword ptr [r10 + NMI_KICK_PHASE], 0
    je @F
    cmp dword ptr [r10 + NMI_KICK_PHASE], 8
    jne invalid
@@:
    test dword ptr [r10 + NMI_KICK_VIRTUAL_PIN], 28h
    jnz invalid
    mov rdx, 04B4E48564E4D494Ah
    cmp [r10 + 0C0h], rdx
    jne invalid
    mov rdx, 100000080h
    cmp [r10 + 0C8h], rdx
    jne invalid
    mov ecx, 8
@@:
    mov rdx, [r10 + rcx * 8 + 08h]
    cmp [r10 + rcx * 8 + 0C8h], rdx
    jne invalid
    dec ecx
    jnz @B
    mov edx, [r10 + NMI_KICK_CPU]
    cmp [r10 + 110h], edx
    jne invalid
    mov edx, [r10 + NMI_KICK_CPU + 4]
    cmp [r10 + 114h], edx
    jne invalid
    cmp dword ptr [r10 + 118h], 2
    jne invalid
    cmp dword ptr [r10 + 11Ch], 0
    jne invalid
    mov rdx, [r10 + 120h]
    test rdx, rdx
    jz invalid
    cmp [r10 + 128h], rdx
    jne invalid
    cmp [r10 + 78h], rdx
    jne invalid
    cmp qword ptr [r10 + 130h], 0
    jne invalid
    cmp qword ptr [r10 + 138h], 0
    jne invalid
    mov ecx, 4016h
    NATIVE_NMI_READ rcx, rdx, invalid
    mov r11d, 80000202h
    cmp rdx, r11
    jne invalid
    mov ecx, 4824h
    NATIVE_NMI_READ rcx, rdx, invalid
    mov r11, rdx
    shr r11, 20h
    jnz invalid
    and edx, 0Bh
    cmp edx, 8
    jne invalid
    mov ecx, 4826h
    NATIVE_NMI_READ rcx, rdx, invalid
    cmp rdx, 2
    ja invalid
    mov ecx, 4000h
    NATIVE_NMI_READ rcx, rdx, invalid
    mov r11d, [r10 + NMI_KICK_PIN]
    cmp rdx, r11
    je pinReady
    cmp dword ptr [r10 + NMI_KICK_PHASE], 8
    jne invalid
    or r11d, 40h
    cmp rdx, r11
    jne invalid
pinReady:
    mov ecx, 400Ch
    NATIVE_NMI_READ rcx, rdx, invalid
    mov r11d, [r10 + NMI_KICK_EXIT]
    cmp rdx, r11
    jne invalid
    mov dword ptr [r10 + NMI_KICK_PHASE], 8
    mov ecx, 482Eh
    xor edx, edx
    NATIVE_NMI_WRITE rcx, rdx, invalid
    NATIVE_NMI_READ rcx, rdx, invalid
    test rdx, rdx
    jnz invalid
    mov r11d, [r10 + NMI_KICK_PIN]
    or r11d, 40h
    mov ecx, 4000h
    mov rdx, r11
    NATIVE_NMI_WRITE rcx, rdx, invalid
    NATIVE_NMI_READ rcx, rdx, invalid
    cmp rdx, r11
    jne invalid
    jmp done
endm
