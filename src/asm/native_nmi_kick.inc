NMI_KICK_FROM_ENTRY equ 100h
NMI_KICK_SIGNATURE equ 04B4E48564E4D494Bh
NMI_KICK_OWNER equ 10h
NMI_KICK_IDT equ 18h
NMI_KICK_FRAME equ 20h
NMI_KICK_VMCS01 equ 28h
NMI_KICK_VMCS02 equ 30h
NMI_KICK_EPOCH equ 38h
NMI_KICK_SEQUENCE equ 40h
NMI_KICK_GENERATION equ 48h
NMI_KICK_CPU equ 50h
NMI_KICK_PHASE equ 58h
NMI_KICK_VIRTUAL_PIN equ 5Ch
NMI_KICK_PIN equ 60h
NMI_KICK_EXIT equ 64h
NMI_KICK_PIN_CAP equ 68h
NMI_KICK_EXIT_CAP equ 70h
NMI_KICK_CLAIM equ 80h
NMI_KICK_PRIMARY equ 88h
NMI_KICK_STEP_READY equ 8Ch
NMI_KICK_PRIMARY_CAP equ 90h
NMI_KICK_STEP_CAPTURE equ 98h
NMI_KICK_VIRTUAL_EXIT equ 0A0h
NMI_KICK_TIMER_MODE equ 0A4h
NMI_KICK_MTF_FENCE equ 0A8h
NMI_KICK_DISPLACED_EVENT equ 0ACh
NMI_KICK_REMAINING_TIMER equ 0B0h
NMI_KICK_RESERVED_WORD equ 0B4h
NMI_KICK_TIMER_CAPTURE equ 0B8h
include native_nmi_ack.inc

; the private IDT and sealed frame identify the LP without relying on guest GS
NATIVE_VALIDATE_NESTED_NMI_CAPTURE macro invalid, frame
    lea r10, [rax + 40h]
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
    mov rdx, [rax + NATIVE_ENTRY_ORIGINAL]
    cmp [r9 + 20h], rdx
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
    cmp dword ptr [r9 + 34h], 0
    jne invalid
    cmp qword ptr [r9 + 50h], 0
    jne invalid
    cmp qword ptr [r9 + 70h], 1
    ja invalid
    cmp qword ptr [r9 + 78h], 0
    jne invalid
endm

; only RCX, RDX and R9-R11 are scratch; RAX, R8 and the sealed RSP stay intact
NATIVE_ARM_NESTED_NMI_KICK macro invalid, done, frame:=<rsp>
    local actionReady, pinDependencyReady, pinReady, readActivity, deferred
    local pendingReady, phaseReady, stepConfigured, stepPolicyReady, shadow, primaryReady
    local ackFence, nmiBlockingReady, exitTimerReady, activityReady, sharedTimer
    cmp qword ptr [rax + NATIVE_ENTRY_PHASE], 1
    jne done
    cmp qword ptr [rax + 68h], 1
    ja invalid
    cmp dword ptr [rax + 218h], 2
    je pendingReady
    cmp dword ptr [rax + 218h], 0
    jne invalid
    cmp qword ptr [rax + 68h], 0
    jne pendingReady
    cmp dword ptr [rax + NMI_KICK_FROM_ENTRY + NMI_KICK_PHASE], 0
    jne invalid
    jmp done
pendingReady:
    NATIVE_VALIDATE_ENTRY invalid
    cmp r8, [rax + NATIVE_ENTRY_ORIGINAL]
    je invalid
    cmp qword ptr [rax + NATIVE_ENTRY_SEQUENCE], 0
    je invalid
    cmp qword ptr [rax + NATIVE_ENTRY_ACTION], 1
    je actionReady
    cmp qword ptr [rax + NATIVE_ENTRY_ACTION], 2
    jne invalid
actionReady:
    NATIVE_VALIDATE_NESTED_NMI_CAPTURE invalid, frame
    lea r10, [rax + NMI_KICK_FROM_ENTRY]
    mov rdx, NMI_KICK_SIGNATURE
    cmp [r10], rdx
    jne invalid
    mov rdx, 2000000C0h
    cmp [r10 + 08h], rdx
    jne invalid
    mov rdx, [rax + NATIVE_ENTRY_OWNER]
    cmp [r10 + NMI_KICK_OWNER], rdx
    jne invalid
    lea rdx, [rax - NATIVE_ENTRY_OFFSET]
    cmp [r10 + NMI_KICK_IDT], rdx
    jne invalid
    cmp [r10 + NMI_KICK_FRAME], frame
    jne invalid
    mov rdx, [rax + NATIVE_ENTRY_ORIGINAL]
    cmp [r10 + NMI_KICK_VMCS01], rdx
    jne invalid
    cmp [r10 + NMI_KICK_VMCS02], r8
    jne invalid
    cmp qword ptr [r10 + NMI_KICK_EPOCH], 0
    je invalid
    mov rdx, [rax + NATIVE_ENTRY_SEQUENCE]
    cmp [r10 + NMI_KICK_SEQUENCE], rdx
    jne invalid
    cmp qword ptr [r10 + NMI_KICK_GENERATION], 0
    je invalid
    mov edx, [rax + 60h]
    cmp [r10 + NMI_KICK_CPU], edx
    jne invalid
    cmp dword ptr [r10 + NMI_KICK_PHASE], 1
    jbe phaseReady
    cmp dword ptr [r10 + NMI_KICK_PHASE], 5
    je phaseReady
    cmp dword ptr [r10 + NMI_KICK_PHASE], 8
    je phaseReady
    cmp dword ptr [r10 + NMI_KICK_PHASE], 10
    je phaseReady
    cmp dword ptr [r10 + NMI_KICK_PHASE], 11
    jne invalid
phaseReady:
    cmp qword ptr [r10 + NMI_KICK_CLAIM], 0
    jne invalid
    NATIVE_VALIDATE_NMI_TIMER_OVERLAY invalid
    cmp qword ptr [r10 + NMI_KICK_STEP_CAPTURE], 0
    jne invalid
    cmp dword ptr [r10 + NMI_KICK_STEP_READY], 0
    jne stepConfigured
    cmp dword ptr [r10 + NMI_KICK_PRIMARY], 0
    jne invalid
    cmp qword ptr [r10 + NMI_KICK_PRIMARY_CAP], 0
    jne invalid
    cmp dword ptr [r10 + NMI_KICK_PHASE], 5
    je invalid
    jmp stepPolicyReady
stepConfigured:
    cmp dword ptr [r10 + NMI_KICK_STEP_READY], 1
    jne invalid
    mov edx, [r10 + NMI_KICK_PRIMARY_CAP]
    mov ecx, [r10 + NMI_KICK_PRIMARY_CAP + 4]
    not ecx
    test edx, ecx
    jnz invalid
    mov r11d, [r10 + NMI_KICK_PRIMARY]
    test r11d, ecx
    jnz invalid
    and r11d, edx
    cmp r11d, edx
    jne invalid
stepPolicyReady:
    mov edx, [r10 + NMI_KICK_PIN_CAP]
    mov ecx, [r10 + NMI_KICK_PIN_CAP + 4]
    test edx, 40h
    jnz invalid
    test ecx, 40h
    jz invalid
    not ecx
    test edx, ecx
    jnz invalid
    mov r11d, [r10 + NMI_KICK_PIN]
    cmp r11d, [r10 + NMI_KICK_VIRTUAL_PIN]
    jne invalid
    test r11d, NOT 7Fh
    jnz invalid
    mov ecx, r11d
    and ecx, edx
    cmp ecx, edx
    jne invalid
    mov ecx, [r10 + NMI_KICK_PIN_CAP + 4]
    not ecx
    test r11d, ecx
    jnz invalid
    test r11d, 20h
    jz pinDependencyReady
    test r11d, 08h
    jz invalid
pinDependencyReady:
    mov edx, [r10 + NMI_KICK_EXIT_CAP]
    mov ecx, [r10 + NMI_KICK_EXIT_CAP + 4]
    test edx, 400000h
    jnz invalid
    not ecx
    test edx, ecx
    jnz invalid
    mov r11d, [r10 + NMI_KICK_EXIT]
    cmp dword ptr [r10 + NMI_KICK_TIMER_MODE], 1
    jne @F
    test r11d, 400000h
    jz invalid
    jmp exitTimerReady
@@:
    test r11d, 400000h
    jnz invalid
exitTimerReady:
    mov ecx, r11d
    and ecx, edx
    cmp ecx, edx
    jne invalid
    mov ecx, [r10 + NMI_KICK_EXIT_CAP + 4]
    not ecx
    test r11d, ecx
    jnz invalid
    cmp dword ptr [r10 + 118h], 2
    je ackFence
    cmp dword ptr [r10 + NMI_KICK_PHASE], 8
    je invalid
    cmp dword ptr [r10 + NMI_KICK_PHASE], 11
    je invalid
    mov ecx, 4000h
    NATIVE_NMI_READ rcx, rdx, invalid
    mov r11d, [r10 + NMI_KICK_PIN]
    cmp rdx, r11
    je pinReady
    cmp dword ptr [r10 + NMI_KICK_PHASE], 1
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
    mov ecx, 4824h
    NATIVE_NMI_READ rcx, rdx, invalid
    mov r11, rdx
    shr r11, 20h
    jnz invalid
    mov r9d, edx
    test dword ptr [r10 + NMI_KICK_VIRTUAL_PIN], 20h
    jnz readActivity
    test edx, 8
    jz readActivity
    test dword ptr [r10 + NMI_KICK_VIRTUAL_PIN], 08h
    jnz deferred
readActivity:
    mov ecx, 4826h
    NATIVE_NMI_READ rcx, rdx, invalid
    mov r11, rdx
    shr r11, 20h
    jnz invalid
    cmp dword ptr [r10 + NMI_KICK_TIMER_MODE], 1
    jne activityReady
    cmp edx, 1
    ja deferred
activityReady:
    test r9d, 3
    jnz shadow
    test dword ptr [r10 + NMI_KICK_VIRTUAL_PIN], 08h
    jnz nmiBlockingReady
    test r9d, 8
    jnz shadow
nmiBlockingReady:
    cmp edx, 3
    je deferred
    cmp dword ptr [r10 + NMI_KICK_PHASE], 5
    je invalid
    cmp dword ptr [r10 + NMI_KICK_TIMER_MODE], 1
    je sharedTimer
    ; a nested handler may finish an already published arm while this one is interrupted
    mov dword ptr [r10 + NMI_KICK_PHASE], 1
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
    NATIVE_ARM_SHARED_TIMER_NMI invalid, done
shadow:
    test edx, edx
    jnz deferred
    cmp dword ptr [r10 + NMI_KICK_STEP_READY], 1
    jne deferred
    cmp dword ptr [r10 + NMI_KICK_PHASE], 1
    je invalid
    test dword ptr [r10 + NMI_KICK_PRIMARY], 8000000h
    jnz deferred
    test dword ptr [r10 + NMI_KICK_PRIMARY_CAP + 4], 8000000h
    jz deferred
    mov ecx, 4002h
    NATIVE_NMI_READ rcx, rdx, invalid
    mov r11d, [r10 + NMI_KICK_PRIMARY]
    cmp rdx, r11
    je primaryReady
    cmp dword ptr [r10 + NMI_KICK_PHASE], 5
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
    and edx, 800007FFh
    cmp edx, 80000700h
    je deferred
    ; publish before the write so a later handler may finish the same OR safely
    mov dword ptr [r10 + NMI_KICK_PHASE], 5
    mov ecx, 4002h
    mov r11d, [r10 + NMI_KICK_PRIMARY]
    or r11d, 8000000h
    mov rdx, r11
    NATIVE_NMI_WRITE rcx, rdx, invalid
    NATIVE_NMI_READ rcx, rdx, invalid
    cmp rdx, r11
    jne invalid
    jmp done
ackFence:
    NATIVE_ARM_NMI_ACK invalid, done, frame
deferred:
    cmp dword ptr [r10 + NMI_KICK_PHASE], 0
    jne invalid
    jmp done
endm

NATIVE_ARM_NMI_ENTRY macro invalid, done, frame:=<rsp>
    local nestedArm
    NATIVE_ARM_ROOT_NMI invalid, nestedArm, frame
nestedArm:
    NATIVE_ARM_NESTED_NMI_KICK invalid, done, frame
endm
