// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/Utils/ArchHelpers/Arm64.h>

#include <windef.h>
#include <winternl.h>

#include <cstdint>
#include <optional>

namespace FEXCore::Context {
class Context;
}

namespace FEX::Windows {
// Emulates the atomics that Arm can't do in one access, see FEXCore::ArchHelpers::Arm64::HandleUnalignedAccess. A fault
// of the guest's memory in the emulation is a nested exception inside of FEX. It has to be raised as a fault of the
// atomic itself, so the handler of the nested exception ends the emulation and resumes the thread behind it.
// Each thread has its own.
class UnalignedAccess final {
public:
  // Like FEXCore's HandleUnalignedAccess. When the access faults, no part of it was stored, Rec becomes the exception of
  // that fault and the result is empty. The caller then raises Rec at ProgramCounter.
  std::optional<int32_t> Handle(FEXCore::Context::Context& CTX, FEXCore::Core::InternalThreadState* Thread,
                                FEXCore::ArchHelpers::Arm64::UnalignedHandlerType HandlerType, uint64_t ProgramCounter, uint64_t* GPRs,
                                bool IsJIT, EXCEPTION_RECORD& Rec);

  // Whether Rec is a guest fault in the access that this thread emulates. Pc and Sp then become those to resume at.
  // Called once Rec is known to be none of FEX's own faults, such as a write to a trapped page.
  bool HandleFault(const EXCEPTION_RECORD& Rec, uint64_t& Pc, uint64_t& Sp);

private:
  // The stack pointer to resume at after a fault, 0 while no emulation runs
  uint64_t ResumeSp {};
  FEXCore::ArchHelpers::Arm64::UnalignedOperand Operand {};
  EXCEPTION_RECORD Fault {};
};
} // namespace FEX::Windows
