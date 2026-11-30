#pragma once

#include "knhv_nested.h"
#include "nested_model_support.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <utility>

namespace knhv_tests {

struct NestedFixture {
private:
    struct Storage {
        std::array<std::uint8_t, 65536> bytes{};
        knhv::NestedVcpu cpu{};
    };
    const std::unique_ptr<Storage> storage = std::make_unique<Storage>();

public:
    static constexpr std::uint64_t kVmxonOperand = 0x100;
    static constexpr std::uint64_t kVmcsAOperand = 0x108;
    static constexpr std::uint64_t kVmcsBOperand = 0x110;
    static constexpr std::uint64_t kVmcsA = 0x3000;
    static constexpr std::uint64_t kVmcsB = 0x4000;

    std::array<std::uint8_t, 65536>& bytes = storage->bytes;
    knhv::NestedVcpu& cpu = storage->cpu;
    std::uint64_t inaccessible_page = ~0ULL;

    NestedFixture() {
        Store(kVmxonOperand, 0x2000);
        Store(kVmcsAOperand, kVmcsA);
        Store(kVmcsBOperand, kVmcsB);
        const std::uint32_t revision = 1;
        for (const std::size_t page : {0x2000U, 0x3000U, 0x4000U}) {
            std::memcpy(bytes.data() + page, &revision, sizeof(revision));
        }
        knhv::NestedCapabilities capabilities{};
        knhv::InitializeNestedCapabilities(&capabilities);
        const knhv::NestedMemory memory{this, Translate, Read, Write};
        knhv::InitializeNestedVcpu(&cpu, &capabilities, &memory);
        knhv::NestedAdmissionDecision admission{};
        knhv::BuildSyntheticNestedAdmission(1, &admission);
        knhv::BindNestedAdmission(&cpu, &admission);
        cpu.vmxe_enabled = 1;
    }

    static knhv::VmxInstruction Instruction(knhv::VmxOpcode opcode) {
        knhv::VmxInstruction instruction{};
        instruction.version = knhv::kNestedModelVersion;
        instruction.size = sizeof(instruction);
        instruction.opcode = opcode;
        instruction.instruction_length = 3;
        return instruction;
    }

    knhv::NestedResult Run(knhv::VmxOpcode opcode) {
        const auto instruction = Instruction(opcode);
        return knhv::DispatchNestedInstruction(&cpu, &instruction);
    }

    knhv::NestedResult Point(knhv::VmxOpcode opcode, std::uint64_t operand) {
        auto instruction = Instruction(opcode);
        instruction.linear_operand = operand;
        return knhv::DispatchNestedInstruction(&cpu, &instruction);
    }

    bool Start() {
        return Point(knhv::VmxOpcode::Vmxon, kVmxonOperand).status ==
                   knhv::HvStatus::Success &&
               Point(knhv::VmxOpcode::Vmptrld, kVmcsAOperand).status ==
                   knhv::HvStatus::Success;
    }

    knhv::NestedResult ReadField(std::uint32_t encoding) {
        auto instruction = Instruction(knhv::VmxOpcode::Vmread);
        instruction.flags = knhv::kInstructionOperandIsRegister;
        instruction.encoding = encoding;
        return knhv::DispatchNestedInstruction(&cpu, &instruction);
    }

    knhv::NestedResult WriteField(std::uint32_t encoding,
                                  std::uint64_t value) {
        auto instruction = Instruction(knhv::VmxOpcode::Vmwrite);
        instruction.encoding = encoding;
        instruction.source = value;
        return knhv::DispatchNestedInstruction(&cpu, &instruction);
    }

    bool EntryState() {
        const std::array<std::pair<std::uint32_t, std::uint64_t>, 9> fields{{
            {knhv::kVmcsFieldPrimaryControls, 1ULL << 31},
            {knhv::kVmcsFieldSecondaryControls, knhv::kNestedSecondaryEnableEpt},
            {knhv::kVmcsFieldGuestRip, 0x1000},
            {knhv::kVmcsFieldGuestRsp, 0x2000},
            {knhv::kVmcsFieldHostRip, 0x7000},
            {knhv::kVmcsFieldHostRsp, 0x8000},
            {knhv::kVmcsFieldGuestRflags, 2},
            {knhv::kVmcsFieldEptPointer, 0x501E},
            {knhv::kVmcsFieldVmentryIntrInfo, 0},
        }};
        for (const auto& field : fields) {
            if (WriteField(field.first, field.second).status !=
                knhv::HvStatus::Success) return false;
        }
        return true;
    }

    bool Exit() {
        knhv::NestedExitRecord exit{};
        exit.version = knhv::kNestedModelVersion;
        exit.size = sizeof(exit);
        exit.reason = 10;
        exit.instruction_length = 2;
        return knhv::ReflectNestedExit(&cpu, &exit).status ==
               knhv::HvStatus::Success;
    }

    void Store(std::uint64_t offset, std::uint64_t value) {
        std::memcpy(bytes.data() + offset, &value, sizeof(value));
    }

private:
    static bool Translate(void* context, std::uint64_t linear,
                          std::uint64_t* physical, std::uint32_t access) {
        const auto* fixture = static_cast<const NestedFixture*>(context);
        if (fixture == nullptr || physical == nullptr || access == 0 ||
            linear >= fixture->bytes.size()) return false;
        *physical = linear;
        return true;
    }

    static bool Read(void* context, std::uint64_t physical, void* destination,
                     std::uint32_t length) {
        const auto* fixture = static_cast<const NestedFixture*>(context);
        if (fixture == nullptr || destination == nullptr || length == 0 ||
            physical >= fixture->bytes.size() ||
            length > fixture->bytes.size() - physical ||
            (physical & ~0xFFFULL) == fixture->inaccessible_page) return false;
        std::memcpy(destination, fixture->bytes.data() + physical, length);
        return true;
    }

    static bool Write(void* context, std::uint64_t physical, const void* source,
                      std::uint32_t length) {
        auto* fixture = static_cast<NestedFixture*>(context);
        if (fixture == nullptr || source == nullptr || length == 0 ||
            physical >= fixture->bytes.size() ||
            length > fixture->bytes.size() - physical) return false;
        std::memcpy(fixture->bytes.data() + physical, source, length);
        return true;
    }
};

}  // namespace knhv_tests
