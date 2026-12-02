#include "vmm_internal.h"
#include "knhv_native_stop_call.h"

void InvokeNativeStopCall() {
    const u64 caller_flags = __readeflags();
    __try {
        // the IPI_LEVEL callback still needs to establish the return proof's IF contract
        _disable();
        HvCall(HYPERVISOR_MAGIC, VMCALL_UNLOAD, 0, 0);
    }
    __finally {
        if ((caller_flags & (1ULL << 9)) != 0) _enable();
        else _disable();
    }
}
