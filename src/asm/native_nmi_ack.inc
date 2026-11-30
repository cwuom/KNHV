; a published phase may be completed by a later handler before the interrupted one resumes
NATIVE_ARM_SHARED_TIMER_NMI macro invalid, done
    local primaryReady, existingFence, pendingFence, vectoredFence, publishFence
    local writePending, writePrimary, deferred, newFence
    cmp dword ptr [r10 + NMI_KICK_STEP_READY], 1
    jne deferred
    test dword ptr [r10 + NMI_KICK_PRIMARY], 8000000h
    jnz deferred
    test dword ptr [r10 + NMI_KICK_PRIMARY_CAP + 4], 8000000h
    jz deferred
    cmp dword ptr [r10 + NMI_KICK_PHASE], 0
    je @F
    cmp dword ptr [r10 + NMI_KICK_PHASE], 10
    jne invalid
@@:
    mov ecx, 4002h
    NATIVE_NMI_READ rcx, rdx, invalid
    mov r11d, [r10 + NMI_KICK_PRIMARY]
    cmp rdx, r11
    je primaryReady
    cmp dword ptr [r10 + NMI_KICK_PHASE], 10
    jne invalid
    cmp dword ptr [r10 + NMI_KICK_MTF_FENCE], 2
    jne invalid
    or r11d, 8000000h
    cmp rdx, r11
    jne invalid
primaryReady:
    mov ecx, 4016h
    NATIVE_NMI_READ rcx, rdx, invalid
    mov r11, rdx
    shr r11, 20h
    jnz invalid
    cmp dword ptr [r10 + NMI_KICK_PHASE], 10
    je existingFence
newFence:
    mov r11d, edx
    and r11d, 800007FFh
    cmp r11d, 80000700h
    je deferred
    test edx, 80000000h
    jnz vectoredFence
    mov r11d, 1
    jmp publishFence
vectoredFence:
    mov r11d, 2
publishFence:
    shl rdx, 20h
    or rdx, r11
    ; metadata is one atomic store; an interrupted phase with zero metadata is a legal prefix
    mov dword ptr [r10 + NMI_KICK_PHASE], 10
    mov [r10 + NMI_KICK_MTF_FENCE], rdx
    cmp r11d, 1
    je writePending
    jmp writePrimary
existingFence:
    cmp dword ptr [r10 + NMI_KICK_MTF_FENCE], 0
    je newFence
    cmp dword ptr [r10 + NMI_KICK_MTF_FENCE], 1
    je pendingFence
    cmp edx, [r10 + NMI_KICK_DISPLACED_EVENT]
    jne invalid
    jmp writePrimary
pendingFence:
    cmp edx, [r10 + NMI_KICK_DISPLACED_EVENT]
    je writePending
    cmp edx, 80000700h
    jne invalid
writePending:
    mov ecx, 4016h
    mov r11d, 80000700h
    mov rdx, r11
    NATIVE_NMI_WRITE rcx, rdx, invalid
    NATIVE_NMI_READ rcx, rdx, invalid
    cmp rdx, r11
    jne invalid
    jmp done
writePrimary:
    mov ecx, 4002h
    mov r11d, [r10 + NMI_KICK_PRIMARY]
    or r11d, 8000000h
    mov rdx, r11
    NATIVE_NMI_WRITE rcx, rdx, invalid
    NATIVE_NMI_READ rcx, rdx, invalid
    cmp rdx, r11
    jne invalid
    jmp done
deferred:
    cmp dword ptr [r10 + NMI_KICK_PHASE], 0
    jne invalid
    jmp done
endm

; the caller has validated the kick binding and the actual current VMCS02
NATIVE_ARM_NMI_ACK macro invalid, done, frame
    local pinReady, sharedTimer, sharedPrimaryReady, sharedDeferred, sharedPublish
    cmp qword ptr [rax + NATIVE_ENTRY_ACTION], 2
    jne invalid
    cmp dword ptr [r10 + NMI_KICK_PHASE], 0
    je @F
    cmp dword ptr [r10 + NMI_KICK_PHASE], 8
    je @F
    cmp dword ptr [r10 + NMI_KICK_PHASE], 11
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
    cmp dword ptr [r10 + NMI_KICK_TIMER_MODE], 1
    je sharedTimer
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
sharedTimer:
    cmp dword ptr [r10 + NMI_KICK_STEP_READY], 1
    jne sharedDeferred
    mov ecx, 4002h
    NATIVE_NMI_READ rcx, rdx, invalid
    mov r11d, [r10 + NMI_KICK_PRIMARY]
    cmp rdx, r11
    je sharedPrimaryReady
    cmp dword ptr [r10 + NMI_KICK_PHASE], 11
    jne invalid
    or r11d, 8000000h
    cmp rdx, r11
    jne invalid
sharedPrimaryReady:
    test dword ptr [r10 + NMI_KICK_PRIMARY], 8000000h
    jnz sharedDeferred
    test dword ptr [r10 + NMI_KICK_PRIMARY_CAP + 4], 8000000h
    jz sharedDeferred
    cmp dword ptr [r10 + NMI_KICK_PHASE], 11
    jne sharedPublish
    cmp dword ptr [r10 + NMI_KICK_MTF_FENCE], 0
    jne @F
sharedPublish:
    mov dword ptr [r10 + NMI_KICK_PHASE], 11
    mov rdx, 8000020200000002h
    mov [r10 + NMI_KICK_MTF_FENCE], rdx
@@:
    mov ecx, 4002h
    mov r11d, [r10 + NMI_KICK_PRIMARY]
    or r11d, 8000000h
    mov rdx, r11
    NATIVE_NMI_WRITE rcx, rdx, invalid
    NATIVE_NMI_READ rcx, rdx, invalid
    cmp rdx, r11
    jne invalid
    jmp done
sharedDeferred:
    cmp dword ptr [r10 + NMI_KICK_PHASE], 0
    jne invalid
    jmp done
endm

NATIVE_VALIDATE_NMI_TIMER_OVERLAY macro invalid
    local shared, sharedFence, fenceReady, idleFence, pendingFence, ackFence
    cmp dword ptr [r10 + NMI_KICK_RESERVED_WORD], 0
    jne invalid
    cmp dword ptr [r10 + NMI_KICK_TIMER_MODE], 1
    ja invalid
    cmp dword ptr [r10 + NMI_KICK_MTF_FENCE], 2
    ja invalid
    cmp dword ptr [r10 + NMI_KICK_TIMER_MODE], 1
    je shared
    cmp qword ptr [r10 + NMI_KICK_MTF_FENCE], 0
    jne invalid
    cmp qword ptr [r10 + NMI_KICK_REMAINING_TIMER], 0
    jne invalid
    cmp qword ptr [r10 + NMI_KICK_TIMER_CAPTURE], 0
    jne invalid
    test dword ptr [r10 + NMI_KICK_VIRTUAL_EXIT], 400000h
    jnz invalid
    test dword ptr [r10 + NMI_KICK_PIN], 40h
    jnz invalid
    cmp dword ptr [r10 + NMI_KICK_PHASE], 10
    jae invalid
    jmp fenceReady
shared:
    test dword ptr [r10 + NMI_KICK_PIN], 40h
    jz invalid
    cmp dword ptr [r10 + NMI_KICK_PHASE], 1
    je invalid
    cmp dword ptr [r10 + NMI_KICK_PHASE], 8
    je invalid
    cmp dword ptr [r10 + NMI_KICK_PHASE], 10
    je sharedFence
    cmp dword ptr [r10 + NMI_KICK_PHASE], 11
    je ackFence
idleFence:
    cmp qword ptr [r10 + NMI_KICK_MTF_FENCE], 0
    jne invalid
    jmp fenceReady
sharedFence:
    cmp dword ptr [r10 + NMI_KICK_MTF_FENCE], 0
    je idleFence
    cmp dword ptr [r10 + NMI_KICK_MTF_FENCE], 1
    je pendingFence
    test dword ptr [r10 + NMI_KICK_DISPLACED_EVENT], 80000000h
    jz invalid
    mov edx, [r10 + NMI_KICK_DISPLACED_EVENT]
    and edx, 800007FFh
    cmp edx, 80000700h
    je invalid
    jmp fenceReady
pendingFence:
    test dword ptr [r10 + NMI_KICK_DISPLACED_EVENT], 80000000h
    jnz invalid
    jmp fenceReady
ackFence:
    cmp dword ptr [r10 + NMI_KICK_MTF_FENCE], 0
    je idleFence
    cmp dword ptr [r10 + NMI_KICK_MTF_FENCE], 2
    jne invalid
    cmp dword ptr [r10 + NMI_KICK_DISPLACED_EVENT], 80000202h
    jne invalid
fenceReady:
endm
