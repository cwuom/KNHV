#include <windows.h>
#include <intrin.h>

#include <cstdint>
#include <cstdio>
#include <vector>

#include "../preflight/cpu_matrix_topology.h"

namespace {

using knhv::preflight::LogicalProcessor;
using knhv::preflight::QueryActiveProcessorTopology;

constexpr std::uint32_t kProbeLeaf = 0x13371337U;
constexpr std::uint32_t kProbeSubleaf = 0x56455249U;
constexpr std::uint32_t kProbeSignatureEax = 0x48565031U;
constexpr std::uint32_t kProbeSignatureEdx = 0x564D5831U;
constexpr unsigned kProbeRounds = 4;

struct ProbeResult {
    bool ok = false;
    std::uint32_t firstVmexits = 0;
    std::uint32_t lastVmexits = 0;
    std::uint32_t eax = 0;
    std::uint32_t ebx = 0;
    std::uint32_t ecx = 0;
    std::uint32_t edx = 0;
};

bool isCurrentProcessor(const LogicalProcessor& cpu) {
    PROCESSOR_NUMBER current{};
    GetCurrentProcessorNumberEx(&current);
    return current.Group == cpu.group && current.Number == cpu.number;
}

DWORD pinCurrentThread(const LogicalProcessor& cpu) {
    if (cpu.number >= knhv::preflight::kAffinityBits) {
        return ERROR_INVALID_PARAMETER;
    }

    GROUP_AFFINITY affinity{};
    affinity.Group = cpu.group;
    affinity.Mask = static_cast<KAFFINITY>(1) << cpu.number;
    if (!SetThreadGroupAffinity(GetCurrentThread(), &affinity, nullptr)) {
        return GetLastError();
    }

    return isCurrentProcessor(cpu) ? ERROR_SUCCESS : ERROR_RETRY;
}

ProbeResult probeCurrentProcessor() {
    ProbeResult result{};
    std::uint32_t previousCount = 0;

    for (unsigned round = 0; round < kProbeRounds; ++round) {
        int regs[4]{};
        __cpuidex(regs,
                  static_cast<int>(kProbeLeaf),
                  static_cast<int>(kProbeSubleaf));

        const auto eax = static_cast<std::uint32_t>(regs[0]);
        const auto ebx = static_cast<std::uint32_t>(regs[1]);
        const auto ecx = static_cast<std::uint32_t>(regs[2]);
        const auto edx = static_cast<std::uint32_t>(regs[3]);
        const bool sameProcessor = round == 0 || ebx == result.ebx;

        result.eax = eax;
        result.ebx = ebx;
        result.ecx = ecx;
        result.edx = edx;

        if (eax != kProbeSignatureEax || edx != kProbeSignatureEdx ||
            !sameProcessor) {
            return result;
        }

        if (round == 0) {
            result.firstVmexits = ecx;
        } else if (ecx <= previousCount) {
            return result;
        }

        previousCount = ecx;
        result.lastVmexits = ecx;
    }

    result.ok = true;
    return result;
}

} // namespace

int main() {
    std::puts("KNHV VMX non-root self-test");
    std::puts("probe: private CPUID leaf -> VM-exit handler -> signed response");

    int featureRegs[4]{};
    __cpuid(featureRegs, 1);
    const bool hypervisorBit =
        (static_cast<std::uint32_t>(featureRegs[2]) & (1U << 31)) != 0;
    std::printf("CPUID.1 hypervisor-present bit: %u (not used for verdict)\n\n",
                hypervisorBit ? 1U : 0U);

    const auto topology = QueryActiveProcessorTopology();
    if (topology.error != ERROR_SUCCESS) {
        std::printf("Active processor topology query failed (win32=%lu).\n", topology.error);
        std::puts("VERDICT: full-core VMX probe failed.");
        return 2;
    }
    const auto& processors = topology.processors;

    GROUP_AFFINITY originalAffinity{};
    if (!GetThreadGroupAffinity(GetCurrentThread(), &originalAffinity)) {
        std::printf("Saving thread affinity failed (win32=%lu).\n", GetLastError());
        std::puts("VERDICT: full-core VMX probe failed.");
        return 2;
    }

    unsigned passed = 0;
    std::vector<std::uint8_t> seen(processors.size());
    for (const auto& cpu : processors) {
        const auto error = pinCurrentThread(cpu);
        if (error != ERROR_SUCCESS) {
            std::printf("CPU %02u (group %u:%u): FAIL affinity error=%lu\n",
                        cpu.index,
                        static_cast<unsigned>(cpu.group),
                        static_cast<unsigned>(cpu.number),
                        error);
            continue;
        }

        const auto result = probeCurrentProcessor();
        if (result.ok && isCurrentProcessor(cpu) &&
            result.ebx < seen.size() && !seen[result.ebx]) {
            seen[result.ebx] = 1;
            ++passed;
            std::printf(
                "CPU %02u (group %u:%u): PASS vmexits=%u->%u\n",
                result.ebx,
                static_cast<unsigned>(cpu.group),
                static_cast<unsigned>(cpu.number),
                result.firstVmexits,
                result.lastVmexits);
        } else {
            std::printf(
                "CPU %02u (group %u:%u): FAIL eax=%08X ebx=%08X ecx=%08X edx=%08X\n",
                cpu.index,
                static_cast<unsigned>(cpu.group),
                static_cast<unsigned>(cpu.number),
                result.eax,
                result.ebx,
                result.ecx,
                result.edx);
        }
    }

    if (!SetThreadGroupAffinity(GetCurrentThread(), &originalAffinity, nullptr)) {
        std::printf("Restoring thread affinity failed (win32=%lu).\n", GetLastError());
        std::puts("VERDICT: full-core VMX probe failed.");
        return 2;
    }

    std::printf("\nSummary: %u/%zu logical processors PASS\n",
                passed,
                processors.size());

    const auto confirmed = QueryActiveProcessorTopology();
    if (confirmed.error != ERROR_SUCCESS || confirmed.processors != processors) {
        const auto error = confirmed.error != ERROR_SUCCESS ? confirmed.error : ERROR_RETRY;
        std::printf("Active processor topology was not stable (win32=%lu).\n", error);
        std::puts("VERDICT: full-core VMX probe failed.");
        return 2;
    }

    if (passed == processors.size()) {
        std::puts("VERDICT: every active logical processor answered from KNHV's VM-exit path.");
        return 0;
    }

    std::puts("VERDICT: full-core VMX probe failed.");
    return 1;
}
