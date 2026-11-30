#include <windows.h>
#include <intrin.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "../preflight/cpu_matrix_topology.h"
#include "../src/include/knhv_hypervisor_cpuid.h"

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

bool readStatusCpuid(void* context, knhv::u32 leaf, knhv::u32 subleaf,
                     knhv::CpuidResult& result) {
    const auto& cpu = *static_cast<const LogicalProcessor*>(context);
    if (!isCurrentProcessor(cpu)) return false;
    int registers[4]{};
    __cpuidex(registers, static_cast<int>(leaf), static_cast<int>(subleaf));
    result = {static_cast<knhv::u32>(registers[0]), static_cast<knhv::u32>(registers[1]),
              static_cast<knhv::u32>(registers[2]), static_cast<knhv::u32>(registers[3])};
    return isCurrentProcessor(cpu);
}

const char* discoveryName(knhv::KnhvDiscoveryState state) {
    switch (state) {
    case knhv::KnhvDiscoveryState::Absent: return "not-present";
    case knhv::KnhvDiscoveryState::OtherHypervisor: return "other-hypervisor";
    case knhv::KnhvDiscoveryState::UnsupportedInterface: return "unsupported-interface";
    case knhv::KnhvDiscoveryState::InvalidStatus: return "invalid-status";
    case knhv::KnhvDiscoveryState::Present: return "present";
    default: return "read-failed";
    }
}

void printProcessorStatus(const LogicalProcessor& cpu,
                          const knhv::KnhvHypervisorStatus& status) {
    char vendor[13]{};
    std::memcpy(vendor, &status.vendor.ebx, 4);
    std::memcpy(vendor + 4, &status.vendor.ecx, 4);
    std::memcpy(vendor + 8, &status.vendor.edx, 4);
    for (unsigned index = 0; index < 12; ++index) {
        if (vendor[index] < ' ' || vendor[index] > '~') vendor[index] = '.';
    }
    std::printf("CPU %02u (group %u:%u): KNHV=%s", cpu.index,
                static_cast<unsigned>(cpu.group), static_cast<unsigned>(cpu.number),
                discoveryName(status.state));
    if (status.state == knhv::KnhvDiscoveryState::Present) {
        std::printf(" interface=KN#1 vmcs02=%s nested_engine=%s"
                    " generation=0x%016llX hardware_l2=not-verified",
                    (status.status.ecx & knhv::kKnhvStatusVmcs02Verified) != 0
                        ? "verified" : "not-verified",
                    status.nested_engine_available ? "available" : "not-advertised",
                    static_cast<unsigned long long>(status.nested_engine_generation));
    } else if (status.state != knhv::KnhvDiscoveryState::Absent &&
               status.state != knhv::KnhvDiscoveryState::ReadFailed) {
        std::printf(" vendor=\"%s\"", vendor);
    }
    std::putchar('\n');
}

int queryStatus() {
    std::puts("KNHV per-CPU discovery status");
    std::puts("VMCS02 verification is a local control-page check.");
    std::puts("Engine availability is published state; this query does not validate hardware L2.");
    const auto topology = QueryActiveProcessorTopology();
    if (topology.error != ERROR_SUCCESS) {
        std::printf("Status topology query failed (win32=%lu).\n", topology.error);
        return 2;
    }
    GROUP_AFFINITY originalAffinity{};
    if (!GetThreadGroupAffinity(GetCurrentThread(), &originalAffinity)) {
        std::printf("Saving thread affinity failed (win32=%lu).\n", GetLastError());
        return 2;
    }
    unsigned present = 0;
    unsigned verified = 0;
    unsigned engineAvailable = 0;
    bool sampleFailed = false;
    for (auto cpu : topology.processors) {
        const auto error = pinCurrentThread(cpu);
        if (error != ERROR_SUCCESS) {
            std::printf("CPU %02u (group %u:%u): KNHV=affinity-error win32=%lu\n",
                        cpu.index, static_cast<unsigned>(cpu.group),
                        static_cast<unsigned>(cpu.number), error);
            sampleFailed = true;
            continue;
        }
        const auto status = knhv::QueryKnhvHypervisorStatus(readStatusCpuid, &cpu, cpu.index);
        printProcessorStatus(cpu, status);
        if (status.state == knhv::KnhvDiscoveryState::Present) {
            ++present;
            if ((status.status.ecx & knhv::kKnhvStatusVmcs02Verified) != 0) ++verified;
            if (status.nested_engine_available) ++engineAvailable;
        }
        if (status.state == knhv::KnhvDiscoveryState::ReadFailed) sampleFailed = true;
    }
    if (!SetThreadGroupAffinity(GetCurrentThread(), &originalAffinity, nullptr)) {
        std::printf("Restoring thread affinity failed (win32=%lu).\n", GetLastError());
        return 2;
    }
    const auto confirmed = QueryActiveProcessorTopology();
    if (confirmed.error != ERROR_SUCCESS || confirmed.processors != topology.processors) {
        std::puts("Active processor topology was not stable during status collection.");
        return 2;
    }
    std::printf("Status summary: KNHV=%u/%zu vmcs02_verified=%u/%zu"
                " nested_engine_available=%u/%zu hardware_l2=not-verified\n",
                present, topology.processors.size(), verified, topology.processors.size(),
                engineAvailable, topology.processors.size());
    if (sampleFailed) return 2;
    return present == topology.processors.size() ? 0 : 1;
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::strcmp(argv[1], "--status") == 0) return queryStatus();
    if (argc != 1) {
        std::puts("Usage: KNHV_NativeVmxProbe.exe [--status]");
        return argc == 2 && std::strcmp(argv[1], "--help") == 0 ? 0 : 2;
    }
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
