// SPDX-License-Identifier: MIT
/*
$info$
category: glue ~ Logic that binds various parts together
meta: glue|driver ~ Emulation mainloop related glue logic
tags: glue|driver
desc: Glues Frontend, OpDispatcher and IR Opts & Compilation, LookupCache, Dispatcher and provides the Execution loop entrypoint
$end_info$
*/

// For XXH3_state_t
#define XXH_STATIC_LINKING_ONLY

#include <cstdint>
#ifdef ZYDIS_DISASSEMBLER
#include <Zydis/Zydis.h>
#endif
#include "Interface/Core/ArchHelpers/Arm64Emitter.h"
#include "Interface/Core/LookupCache.h"
#include "Interface/Core/CPUBackend.h"
#include "Interface/Core/CPUID.h"
#include "Interface/Core/Frontend.h"
#include "Interface/Core/OpcodeDispatcher.h"
#include "Interface/Core/JIT/JITClass.h"
#include "Interface/Core/Dispatcher/Dispatcher.h"
#include "Interface/Core/X86Tables/X86Tables.h"
#include <Interface/GDBJIT/GDBJIT.h>
#include "Interface/IR/IR.h"
#include "Interface/IR/IREmitter.h"
#include "Interface/IR/Passes/RegisterAllocationPass.h"
#include "Interface/IR/Passes.h"
#include "Interface/IR/PassManager.h"
#include "Interface/IR/RegisterAllocationData.h"
#include "Utils/Allocator.h"
#include "Utils/Allocator/HostAllocator.h"
#include "Utils/crc32.h"
#include <FEXCore/Utils/SpinWaitLock.h>
#include "Utils/variable_length_integer.h"
#include "Common/SoftFloat.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Core/Thunks.h>
#include <FEXCore/Core/X86Enums.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/HLE/SourcecodeResolver.h>
#include <FEXCore/Utils/Allocator.h>
#include <FEXCore/Utils/ArchHelpers/Arm64.h>
#include <FEXCore/Utils/Event.h>
#include <FEXCore/Utils/File.h>
#include <FEXCore/Utils/LogManager.h>
#include "FEXCore/Utils/SignalScopeGuards.h"
#include <FEXCore/Utils/Threads.h>
#include <FEXCore/Utils/Profiler.h>
#include <FEXCore/Utils/SHMStats.h>
#include <FEXCore/fextl/fmt.h>
#include <FEXCore/fextl/memory.h>
#include <FEXCore/fextl/set.h>
#include <FEXCore/fextl/sstream.h>
#include <FEXCore/fextl/vector.h>
#include <FEXHeaderUtils/Syscalls.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <fcntl.h>
#include <functional>
#include <mutex>
#include <queue>
#include <ranges>
#include <shared_mutex>
#include <signal.h>
#include <stdio.h>
#include <string_view>
#include <sys/stat.h>
#include <type_traits>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <xxhash.h>

namespace FEXCore::Context {
ContextImpl::ContextImpl(const FEXCore::HostFeatures& Features)
  : HostFeatures {Features}
  , CPUID {this}
  , CodeCache {*this} {
  if (!Config.Is64BitMode()) {
    // When operating in 32-bit mode, the virtual memory we care about is only the lower 32-bits.
    Config.VirtualMemSize = 1ULL << 32;
  }

  if (Config.BlockJITNaming() || Config.GlobalJITNaming() || Config.LibraryJITNaming()) {
    // Only initialize symbols file if enabled. Ensures we don't pollute /tmp with empty files.
    Symbols.InitFile(Features.ProcessPID);
  }

  uint64_t FrequencyCounter = FEXCore::GetCycleCounterFrequency();
  if (FrequencyCounter && FrequencyCounter < FEXCore::Context::TSC_SCALE_MAXIMUM && Config.SmallTSCScale()) {
    // Scale TSC until it is at the minimum required.
    while (FrequencyCounter < FEXCore::Context::TSC_SCALE_MAXIMUM) {
      FrequencyCounter <<= 1;
      ++Config.TSCScale;
    }
  }

  // Track atomic TSO emulation configuration. This must be final before the disk cache is initialized below.
  SupportsHardwareTSO = Features.SupportsHardwareTSO;
  UpdateAtomicTSOEmulationConfig();

#ifdef ARCHITECTURE_arm64
  FEXCore::ArchHelpers::Arm64::SetSupportsLSE(Features.SupportsAtomics);
#endif

#ifndef _WIN32
  // Check if the kernel supports getrandom().
  uint64_t Probe {};
  HostRNGAvailable = FHU::Syscalls::getrandom(&Probe, sizeof(Probe), 0) == sizeof(Probe);
#else
  HostRNGAvailable = true;
#endif

  DiskCache.Init(this);
}

struct GetFrameBlockInfoResult {
  const CPU::CPUBackend::JITCodeHeader* InlineHeader;
  const CPU::CPUBackend::JITCodeTail* InlineTail;
};
static GetFrameBlockInfoResult GetFrameBlockInfo(FEXCore::Core::CpuStateFrame* Frame) {
  const uint64_t BlockBegin = Frame->State.InlineJITBlockHeader;
  auto InlineHeader = reinterpret_cast<const CPU::CPUBackend::JITCodeHeader*>(BlockBegin);

  if (InlineHeader) {
    auto InlineTail = reinterpret_cast<const CPU::CPUBackend::JITCodeTail*>(Frame->State.InlineJITBlockHeader + InlineHeader->OffsetToBlockTail);
    return {InlineHeader, InlineTail};
  }

  return {InlineHeader, nullptr};
}

bool ContextImpl::IsAddressInCurrentBlock(FEXCore::Core::InternalThreadState* Thread, uint64_t Address, uint64_t Size) {
  auto [_, InlineTail] = GetFrameBlockInfo(Thread->CurrentFrame);
  return InlineTail && (Address + Size > InlineTail->RIP && Address < InlineTail->RIP + InlineTail->GuestSize);
}

bool ContextImpl::IsCurrentBlockSingleInst(FEXCore::Core::InternalThreadState* Thread) {
  auto [_, InlineTail] = GetFrameBlockInfo(Thread->CurrentFrame);
  return InlineTail && InlineTail->SingleInst;
}

uint64_t ContextImpl::GetGuestBlockEntry(FEXCore::Core::InternalThreadState* Thread) {
  auto [_, InlineTail] = GetFrameBlockInfo(Thread->CurrentFrame);
  return InlineTail ? InlineTail->RIP : 0;
}

uint64_t ContextImpl::RestoreRIPFromHostPC(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC) {
  const auto Frame = Thread->CurrentFrame;
  const uint64_t BlockBegin = Frame->State.InlineJITBlockHeader;
  auto [InlineHeader, InlineTail] = GetFrameBlockInfo(Thread->CurrentFrame);

  if (InlineHeader) {
    // Check if the host PC is currently within a code block.
    // If it is then RIP can be reconstructed from the beginning of the code block.
    // This is currently as close as FEX can get RIP reconstructions.
    if (HostPC >= reinterpret_cast<uint64_t>(BlockBegin) && HostPC < reinterpret_cast<uint64_t>(BlockBegin + InlineTail->Size)) {

      auto RIPEntry =
        reinterpret_cast<const uint8_t*>(Frame->State.InlineJITBlockHeader + InlineHeader->OffsetToBlockTail + InlineTail->OffsetToRIPEntries);

      // Reconstruct RIP from JIT entries for this block.
      uint64_t StartingHostPC = BlockBegin;
      uint64_t StartingGuestRIP = InlineTail->RIP;

      for (uint32_t i = 0; i < InlineTail->NumberOfRIPEntries; ++i) {
        auto Offset = FEXCore::Utils::vl64pair::Decode(RIPEntry);
        RIPEntry += Offset.Size;
        if (HostPC >= (StartingHostPC + Offset.IntegerARMPC)) {
          // We are beyond this entry, keep going forward.
          StartingHostPC += Offset.IntegerARMPC;
          StartingGuestRIP += Offset.IntegerX86RIP;
        } else {
          // Passed where the Host PC is at. Break now.
          break;
        }
      }
      return StartingGuestRIP;
    }
  }

  // Fallback to what is stored in the RIP currently.
  return Frame->State.rip;
}

bool ContextImpl::IsCodeValidationRead(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC) const {
  if (!IsAddressInCodeBuffer(Thread, HostPC)) {
    return false;
  }

  // ValidateCode loads each part of the code into TMP3 with a post-indexed LDR, LDRH or LDRB from TMP2 and adds it to
  // the CRC in TMP1 with a CRC32B, H, W or X right after. Nothing else in the JIT emits these CRC32s: the guest's CRC32
  // is CRC32C, see DEF_OP(ValidateCode) and DEF_OP(CRC32).
  const auto* Code = reinterpret_cast<const uint32_t*>(HostPC);
  const uint32_t Load = Code[0];
  const uint32_t CRC = Code[1];
  constexpr uint32_t LoadPostIndexMask = 0x3fe00c00, LoadPostIndex = 0x38400400;
  constexpr uint32_t CRC32Mask = 0x7fe0f000, CRC32 = 0x1ac04000;
  const auto Rt = [](uint32_t Inst) {
    return Inst & 0x1f;
  };
  const auto Rd = Rt;
  const auto Rn = [](uint32_t Inst) {
    return (Inst >> 5) & 0x1f;
  };
  const auto Rm = [](uint32_t Inst) {
    return (Inst >> 16) & 0x1f;
  };
  return (Load & LoadPostIndexMask) == LoadPostIndex && Rt(Load) == CPU::TMP3.Idx() && Rn(Load) == CPU::TMP2.Idx() &&
         (CRC & CRC32Mask) == CRC32 && Rm(CRC) == CPU::TMP3.Idx() && Rd(CRC) == CPU::TMP1.Idx();
}

namespace {
  // Reads the entries that follow a JITCodeTail. Every read stays inside the
  // block, and Valid turns false when the data ends early or is out of range.
  class TailReader final {
    const uint8_t* Data;
    const uint8_t* End;
    bool Valid;

    // Decodes from a copy, as a vl64 or vl64pair can read past its first byte
    // before its size is known.
    auto Read(auto Decode, size_t MaxSize) {
      uint8_t Bytes[17] {};
      memcpy(Bytes, Data, Valid ? std::min<size_t>(MaxSize, End - Data) : 0);
      const auto Decoded = Decode(Bytes);
      Valid = Valid && Decoded.Size <= static_cast<size_t>(End - Data);
      Data += Valid ? Decoded.Size : 0;
      return Decoded;
    }

  public:
    TailReader(const uint8_t* Data, const uint8_t* End)
      : Data {Data}
      , End {End}
      , Valid {Data < End} {}

    int64_t ReadVL64(int64_t Max) {
      const auto Integer = Read([](const uint8_t* Bytes) { return FEXCore::Utils::vl64::Decode(Bytes); }, 9).Integer;
      Valid = Valid && Integer >= 0 && Integer <= Max;
      return Valid ? Integer : 0;
    }

    uint8_t ReadU8() {
      Valid = Valid && Data < End;
      return Valid ? *Data++ : uint8_t {};
    }

    void SkipRIPEntries(uint32_t Count) {
      for (uint32_t i = 0; Valid && i < Count; ++i) {
        Read([](const uint8_t* Bytes) { return FEXCore::Utils::vl64pair::Decode(Bytes); }, 17);
      }
    }

    // The part with its size in front, which this reader continues after.
    TailReader ReadPart() {
      const auto Size = ReadVL64(Remaining());
      TailReader Part {Data, Data + Size};
      Data += Size;
      return Part;
    }

    int64_t Remaining() const {
      return End - Data;
    }

    bool IsValid() const {
      return Valid;
    }
  };
} // namespace

void ContextImpl::ReconstructPendingVectors(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC, const __uint128_t* HostVRegs,
                                            uint64_t HostSP) {
  using CPU::CPUBackend;
  using IR::PendingVectorState;
  const auto Frame = Thread->CurrentFrame;
  const uint64_t BlockBegin = Frame->State.InlineJITBlockHeader;
  auto [InlineHeader, InlineTail] = GetFrameBlockInfo(Frame);
  if (!InlineHeader || !InlineTail->HasPendingVectors || HostPC < BlockBegin || HostPC >= BlockBegin + InlineTail->Size) {
    return;
  }

  const uint64_t BlockSize = InlineTail->Size;
  TailReader Tail {reinterpret_cast<const uint8_t*>(BlockBegin + InlineHeader->OffsetToBlockTail + InlineTail->OffsetToRIPEntries),
                   reinterpret_cast<const uint8_t*>(BlockBegin + BlockSize)};
  Tail.SkipRIPEntries(InlineTail->NumberOfRIPEntries);
  const int64_t SpillSlotCount = Tail.ReadVL64(BlockSize / CPUBackend::MaxSpillSlotSize);
  auto Entries = Tail.ReadPart();

  struct Register {
    PendingVectorState State {PendingVectorState::STORED};
    bool InSpillSlot {};
    uint32_t Location {};
  };
  std::array<Register, IR::PendingVectorCount> Registers;

  uint64_t Offset {};
  while (Entries.IsValid() && Entries.Remaining()) {
    Offset += Entries.ReadVL64((BlockSize - Offset) / 4) * 4;
    if (HostPC < BlockBegin + Offset) {
      break;
    }

    const uint8_t Header = Entries.ReadU8();
    const uint32_t Index = Header & CPUBackend::PendingVectorIndex;
    const uint8_t State = Header >> CPUBackend::PendingVectorStateShift;
    if (State == FEXCore::ToUnderlying(PendingVectorState::ALL_STORED) || State == FEXCore::ToUnderlying(PendingVectorState::MMX_STORED)) {
      const bool All = State == FEXCore::ToUnderlying(PendingVectorState::ALL_STORED);
      std::fill_n(Registers.begin(), All ? IR::PendingVectorCount : IR::PendingVectorMMXCount, Register {});
      continue;
    }
    if (Index >= IR::PendingVectorCount) {
      return;
    }

    auto& Entry = Registers[Index];
    const bool HasValue = State < FEXCore::ToUnderlying(PendingVectorState::ZERO);
    Entry.InSpillSlot = HasValue && (State & CPUBackend::PendingVectorInSpillSlot);
    Entry.State = static_cast<PendingVectorState>(Entry.InSpillSlot ? State & ~CPUBackend::PendingVectorInSpillSlot : State);
    if (Entry.InSpillSlot) {
      Entry.Location = Entries.ReadVL64(SpillSlotCount - 1);
    } else if (HasValue) {
      Entry.Location = Entries.ReadU8() & 0x1f;
    }
  }
  if (!Tail.IsValid() || !Entries.IsValid()) {
    return;
  }

  for (uint32_t i = 0; i < IR::PendingVectorCount; ++i) {
    const auto& Entry = Registers[i];
    if (Entry.State == PendingVectorState::STORED) {
      continue;
    }

    uint64_t Value[2] {};
    if (Entry.InSpillSlot) {
      memcpy(Value, reinterpret_cast<const void*>(HostSP + Entry.Location * CPUBackend::MaxSpillSlotSize), sizeof(Value));
    } else if (Entry.State != PendingVectorState::ZERO) {
      memcpy(Value, &HostVRegs[Entry.Location], sizeof(Value));
    }

    // As FlushRegisterCache writes them.
    auto& State = Frame->State;
    auto* Context = i < IR::PendingVectorMMXCount ? State.mm[i] : State.avx_high[i - IR::PendingVectorMMXCount];
    if (Entry.State == PendingVectorState::PARTIAL) {
      Value[1] = 0xFFFF | (Config.x87ReducedPrecision() ? 0 : Context[1] & ~0xFFFFULL);
    }
    memcpy(Context, Value, sizeof(Value));
  }
}

void ContextImpl::ReconstructX87State(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC, const __uint128_t* HostVRegs, uint64_t HostSP) {
  const auto Frame = Thread->CurrentFrame;
  const uint64_t BlockBegin = Frame->State.InlineJITBlockHeader;
  auto [InlineHeader, InlineTail] = GetFrameBlockInfo(Frame);
  if (!InlineHeader || !InlineTail->HasX87StackMap || HostPC < BlockBegin || HostPC >= BlockBegin + InlineTail->Size) {
    return;
  }

  // The X87StackMap entries follow the RIP entries and the PendingVector
  // entries, see JITCodeTail. A tail that ends early or holds values out of
  // range leaves the thread state as it is.
  const uint64_t BlockSize = InlineTail->Size;
  TailReader Tail {reinterpret_cast<const uint8_t*>(BlockBegin + InlineHeader->OffsetToBlockTail + InlineTail->OffsetToRIPEntries),
                   reinterpret_cast<const uint8_t*>(BlockBegin + BlockSize)};
  Tail.SkipRIPEntries(InlineTail->NumberOfRIPEntries);
  if (InlineTail->HasPendingVectors) {
    Tail.ReadVL64(BlockSize / CPU::CPUBackend::MaxSpillSlotSize);
    Tail.ReadPart();
  }
  // Each entry takes two bytes at least.
  const int64_t Count = Tail.ReadVL64(Tail.Remaining() / 2);
  const int64_t SpillSlotCount = Tail.ReadVL64(BlockSize / CPU::CPUBackend::MaxSpillSlotSize);
  const uint8_t ReducedByte = Tail.ReadU8();
  const bool Reduced = ReducedByte == 1;
  if (ReducedByte > 1) {
    return;
  }

  // Applies the changes of each entry at or before HostPC. An Unknown one in
  // force leaves the thread state as it is.
  bool Found = false;
  bool Unknown = false;
  uint8_t Push {}, ValidMask {}, EmptyMask {}, ValueMask {};
  uint8_t Locations[8] {};
  int64_t SpillSlots[8] {};
  uint64_t Offset {};
  for (int64_t i = 0; Tail.IsValid() && i < Count; ++i) {
    Offset += Tail.ReadVL64((BlockSize - Offset) / 4) * 4;
    if (!Tail.IsValid() || HostPC < BlockBegin + Offset) {
      break;
    }
    Found = true;

    const uint8_t Header = Tail.ReadU8();
    Unknown = Header & CPU::CPUBackend::X87StackMapUnknown;
    if (Unknown) {
      continue;
    }
    Push = Header & CPU::CPUBackend::X87StackMapPush;
    if (Header & CPU::CPUBackend::X87StackMapHasValidMask) {
      ValidMask = Tail.ReadU8();
    }
    if (Header & CPU::CPUBackend::X87StackMapHasEmptyMask) {
      EmptyMask = Tail.ReadU8();
    }
    if (Header & CPU::CPUBackend::X87StackMapHasValueMask) {
      ValueMask = Tail.ReadU8();
    }
    const uint8_t ChangedMask = Header & CPU::CPUBackend::X87StackMapHasChangedMask ? Tail.ReadU8() : 0;
    for (uint32_t Slot = 0; Slot < 8; ++Slot) {
      if (ChangedMask & (1U << Slot)) {
        Locations[Slot] = Tail.ReadU8();
        if (Locations[Slot] & CPU::CPUBackend::X87StackMapInSpillSlot) {
          SpillSlots[Slot] = Tail.ReadVL64(SpillSlotCount - 1);
        }
      }
    }
  }
  if (!Tail.IsValid() || !Found || Unknown) {
    return;
  }

  auto& State = Frame->State;
  const uint8_t ContextTop = State.flags[X86State::X87FLAG_TOP_LOC] & 7;
  for (uint32_t Slot = 0; Slot < 8; ++Slot) {
    if (!(ValueMask & (1U << Slot))) {
      continue;
    }

    const uint8_t Location = Locations[Slot];
    __uint128_t Value;
    if (Location & CPU::CPUBackend::X87StackMapInSpillSlot) {
      memcpy(&Value, reinterpret_cast<const void*>(HostSP + SpillSlots[Slot] * CPU::CPUBackend::MaxSpillSlotSize), sizeof(Value));
    } else {
      Value = HostVRegs[Location & CPU::CPUBackend::X87StackMapRegister];
    }

    // As FlushCachedRegs and X87PCStoreLiveOut write the register slot: an
    // 80-bit float, or in reduced precision a 64-bit float, with the 32-bit
    // float it came from or the integer from FILD m64 in the upper half.
    auto* Reg = State.mm[(ContextTop + Slot) & 7];
    uint64_t Bits {};
    memcpy(&Bits, &Value, sizeof(Bits));
    switch ((Location >> CPU::CPUBackend::X87StackMapFormatShift) & 3) {
    case CPU::CPUBackend::X87StackMapF80: memcpy(Reg, &Value, sizeof(Value)); break;
    case CPU::CPUBackend::X87StackMapDouble:
      if (Reduced) {
        Reg[0] = Bits;
        Reg[1] = 0;
      } else {
        softfloat_state SoftState {};
        const X80SoftFloat Result(&SoftState, std::bit_cast<double>(Bits));
        memcpy(Reg, &Result, sizeof(Result));
        Reg[1] &= 0xffff;
      }
      break;
    case CPU::CPUBackend::X87StackMapSingle: {
      const auto SingleBits = static_cast<uint32_t>(Bits);
      const float Single = std::bit_cast<float>(SingleBits);
      if (Reduced) {
        Reg[0] = std::bit_cast<uint64_t>(static_cast<double>(Single));
        Reg[1] = SingleBits;
      } else {
        softfloat_state SoftState {};
        const X80SoftFloat Result(&SoftState, Single);
        memcpy(Reg, &Result, sizeof(Result));
        Reg[1] &= 0xffff;
      }
      break;
    }
    case CPU::CPUBackend::X87StackMapInt64: {
      const auto Integer = static_cast<int64_t>(Bits);
      if (Reduced) {
        Reg[0] = std::bit_cast<uint64_t>(static_cast<double>(Integer));
        Reg[1] = Bits;
      } else {
        // FILD m64 only keeps its integer in reduced precision.
        const uint64_t Magnitude = Integer < 0 ? 0 - Bits : Bits;
        auto Result = ui64_to_extF80(Magnitude);
        Result.signExp |= Integer < 0 ? 0x8000 : 0;
        memcpy(&Reg[0], &Result.signif, sizeof(Reg[0]));
        Reg[1] = Result.signExp;
      }
      break;
    }
    }
  }

  const auto Rotate = [ContextTop](uint8_t Mask) {
    return static_cast<uint8_t>((Mask << ContextTop) | (Mask >> ((8 - ContextTop) & 7)));
  };
  State.AbridgedFTW = (State.AbridgedFTW | Rotate(ValidMask)) & ~Rotate(EmptyMask);
  State.flags[X86State::X87FLAG_TOP_LOC] = (ContextTop - Push) & 7;
}

uint32_t ContextImpl::ReconstructCompactedEFLAGS(FEXCore::Core::InternalThreadState* Thread, bool WasInJIT, const uint64_t* HostGPRs,
                                                 uint64_t PSTATE) {
  const auto Frame = Thread->CurrentFrame;
  uint32_t EFLAGS {};

  // Currently these flags just map 1:1 inside of the resulting value.
  for (size_t i = 0; i < FEXCore::Core::CPUState::NUM_EFLAG_BITS; ++i) {
    switch (i) {
    case X86State::RFLAG_CF_RAW_LOC:
    case X86State::RFLAG_PF_RAW_LOC:
    case X86State::RFLAG_AF_RAW_LOC:
    case X86State::RFLAG_TF_RAW_LOC:
    case X86State::RFLAG_ZF_RAW_LOC:
    case X86State::RFLAG_SF_RAW_LOC:
    case X86State::RFLAG_OF_RAW_LOC:
    case X86State::RFLAG_DF_RAW_LOC:
      // Intentionally do nothing.
      // These contain multiple bits which can corrupt other members when compacted.
      break;
    default: EFLAGS |= uint32_t {Frame->State.flags[i]} << i; break;
    }
  }

  uint32_t Packed_NZCV {};
  if (WasInJIT) {
    // If we were in the JIT then NZCV is in the CPU's PSTATE object.
    // Packed in to the same bit locations as RFLAG_NZCV_LOC.
    Packed_NZCV = PSTATE;

    // If we were in the JIT then PF and AF are in registers.
    // Move them to the CPUState frame now.
    Frame->State.pf_raw = HostGPRs[CPU::REG_PF.Idx()];
    Frame->State.af_raw = HostGPRs[CPU::REG_AF.Idx()];
  } else {
    // If we were not in the JIT then the NZCV state is stored in the CPUState RFLAG_NZCV_LOC.
    // SF/ZF/CF/OF are packed in a 32-bit value in RFLAG_NZCV_LOC.
    memcpy(&Packed_NZCV, &Frame->State.flags[X86State::RFLAG_NZCV_LOC], sizeof(Packed_NZCV));
  }

  uint32_t OF = (Packed_NZCV >> IR::OpDispatchBuilder::IndexNZCV(X86State::RFLAG_OF_RAW_LOC)) & 1;
  uint32_t CF = (Packed_NZCV >> IR::OpDispatchBuilder::IndexNZCV(X86State::RFLAG_CF_RAW_LOC)) & 1;
  uint32_t ZF = (Packed_NZCV >> IR::OpDispatchBuilder::IndexNZCV(X86State::RFLAG_ZF_RAW_LOC)) & 1;
  uint32_t SF = (Packed_NZCV >> IR::OpDispatchBuilder::IndexNZCV(X86State::RFLAG_SF_RAW_LOC)) & 1;

  // CF is inverted in our representation, undo the invert here.
  CF ^= 1;

  // Pack in to EFLAGS
  EFLAGS |= OF << X86State::RFLAG_OF_RAW_LOC;
  EFLAGS |= CF << X86State::RFLAG_CF_RAW_LOC;
  EFLAGS |= ZF << X86State::RFLAG_ZF_RAW_LOC;
  EFLAGS |= SF << X86State::RFLAG_SF_RAW_LOC;

  // PF calculation is deferred, calculate it now.
  // Popcount the 8-bit flag and then extract the lower bit.
  uint32_t PFByte = Frame->State.pf_raw & 0xff;
  uint32_t PF = std::popcount(PFByte ^ 1) & 1;
  EFLAGS |= PF << X86State::RFLAG_PF_RAW_LOC;

  // AF calculation is deferred, calculate it now.
  // XOR with PF byte and extract bit 4.
  uint32_t AF = ((Frame->State.af_raw ^ PFByte) & (1 << 4)) ? 1 : 0;
  EFLAGS |= AF << X86State::RFLAG_AF_RAW_LOC;

  uint8_t TFByte = Frame->State.flags[X86State::RFLAG_TF_RAW_LOC];
  EFLAGS |= (TFByte & 1) << X86State::RFLAG_TF_RAW_LOC;

  // DF is pretransformed, undo the transform from 1/-1 back to 0/1
  uint8_t DFByte = Frame->State.flags[X86State::RFLAG_DF_RAW_LOC];
  if (DFByte & 0x80) {
    EFLAGS |= 1 << X86State::RFLAG_DF_RAW_LOC;
  }

  return EFLAGS;
}

void ContextImpl::ReconstructXMMRegisters(const FEXCore::Core::InternalThreadState* Thread, __uint128_t* XMM_Low, __uint128_t* YMM_High) {
  const size_t MaximumRegisters = Config.Is64BitMode ? FEXCore::Core::CPUState::NUM_XMMS : 8;

  if (YMM_High != nullptr && HostFeatures.SupportsAVX()) {
    const bool SupportsConvergedRegisters = HostFeatures.SupportsSVE256();

    if (SupportsConvergedRegisters) {
      ///< Output wants to de-interleave
      for (size_t i = 0; i < MaximumRegisters; ++i) {
        memcpy(&XMM_Low[i], &Thread->CurrentFrame->State.xmm.avx.data[i][0], sizeof(__uint128_t));
        memcpy(&YMM_High[i], &Thread->CurrentFrame->State.xmm.avx.data[i][2], sizeof(__uint128_t));
      }
    } else {
      ///< Matches what FEX wants with non-converged registers
      for (size_t i = 0; i < MaximumRegisters; ++i) {
        memcpy(&XMM_Low[i], &Thread->CurrentFrame->State.xmm.sse.data[i][0], sizeof(__uint128_t));
        memcpy(&YMM_High[i], &Thread->CurrentFrame->State.avx_high[i][0], sizeof(__uint128_t));
      }
    }
  } else {
    // Only support SSE, no AVX here, even if requested.
    memcpy(XMM_Low, Thread->CurrentFrame->State.xmm.sse.data, MaximumRegisters * sizeof(__uint128_t));
  }
}

void ContextImpl::SetXMMRegistersFromState(FEXCore::Core::InternalThreadState* Thread, const __uint128_t* XMM_Low, const __uint128_t* YMM_High) {
  const size_t MaximumRegisters = Config.Is64BitMode ? FEXCore::Core::CPUState::NUM_XMMS : 8;
  if (YMM_High != nullptr && HostFeatures.SupportsAVX()) {
    const bool SupportsConvergedRegisters = HostFeatures.SupportsSVE256();

    if (SupportsConvergedRegisters) {
      ///< Output wants to de-interleave
      for (size_t i = 0; i < MaximumRegisters; ++i) {
        memcpy(&Thread->CurrentFrame->State.xmm.avx.data[i][0], &XMM_Low[i], sizeof(__uint128_t));
        memcpy(&Thread->CurrentFrame->State.xmm.avx.data[i][2], &YMM_High[i], sizeof(__uint128_t));
      }
    } else {
      ///< Matches what FEX wants with non-converged registers
      for (size_t i = 0; i < MaximumRegisters; ++i) {
        memcpy(&Thread->CurrentFrame->State.xmm.sse.data[i][0], &XMM_Low[i], sizeof(__uint128_t));
        memcpy(&Thread->CurrentFrame->State.avx_high[i][0], &YMM_High[i], sizeof(__uint128_t));
      }
    }
  } else {
    // Only support SSE, no AVX here, even if requested.
    memcpy(Thread->CurrentFrame->State.xmm.sse.data, XMM_Low, MaximumRegisters * sizeof(__uint128_t));
  }
}

void ContextImpl::SetFlagsFromCompactedEFLAGS(FEXCore::Core::InternalThreadState* Thread, uint32_t EFLAGS) {
  const auto Frame = Thread->CurrentFrame;
  for (size_t i = 0; i < FEXCore::Core::CPUState::NUM_EFLAG_BITS; ++i) {
    switch (i) {
    case X86State::RFLAG_OF_RAW_LOC:
    case X86State::RFLAG_CF_RAW_LOC:
    case X86State::RFLAG_ZF_RAW_LOC:
    case X86State::RFLAG_SF_RAW_LOC:
      // Intentionally do nothing.
      break;
    case X86State::RFLAG_AF_RAW_LOC:
      // AF stored in bit 4 in our internal representation. It is also
      // XORed with byte 4 of the PF byte, but we write that as zero here so
      // we don't need any special handling for that.
      Frame->State.af_raw = (EFLAGS & (1U << i)) ? (1 << 4) : 0;
      break;
    case X86State::RFLAG_PF_RAW_LOC:
      // PF is inverted in our internal representation.
      Frame->State.pf_raw = (EFLAGS & (1U << i)) ? 0 : 1;
      break;
    case X86State::RFLAG_DF_RAW_LOC:
      // DF is encoded as 1/-1
      Frame->State.flags[i] = (EFLAGS & (1U << i)) ? 0xff : 1;
      break;
    default: Frame->State.flags[i] = (EFLAGS & (1U << i)) ? 1 : 0; break;
    }
  }

  // Calculate packed NZCV. Note CF is inverted.
  uint32_t Packed_NZCV {};
  Packed_NZCV |= (EFLAGS & (1U << X86State::RFLAG_OF_RAW_LOC)) ? 1U << IR::OpDispatchBuilder::IndexNZCV(X86State::RFLAG_OF_RAW_LOC) : 0;
  Packed_NZCV |= (EFLAGS & (1U << X86State::RFLAG_CF_RAW_LOC)) ? 0 : 1U << IR::OpDispatchBuilder::IndexNZCV(X86State::RFLAG_CF_RAW_LOC);
  Packed_NZCV |= (EFLAGS & (1U << X86State::RFLAG_ZF_RAW_LOC)) ? 1U << IR::OpDispatchBuilder::IndexNZCV(X86State::RFLAG_ZF_RAW_LOC) : 0;
  Packed_NZCV |= (EFLAGS & (1U << X86State::RFLAG_SF_RAW_LOC)) ? 1U << IR::OpDispatchBuilder::IndexNZCV(X86State::RFLAG_SF_RAW_LOC) : 0;
  memcpy(&Frame->State.flags[X86State::RFLAG_NZCV_LOC], &Packed_NZCV, sizeof(Packed_NZCV));

  // Reserved, Read-As-1, Write-as-1
  Frame->State.flags[X86State::RFLAG_RESERVED_LOC] = 1;
  // Interrupt Flag. Can't be written by CPL-3 userland.
  Frame->State.flags[X86State::RFLAG_IF_LOC] = 1;
}

bool ContextImpl::InitCore() {
  if (CodeCache.IsGeneratingCache || FEXCore::Config::Get_ENABLECODECACHINGWIP()) {
    // Start with a larger code buffer to avoid resizes that would discard code
    StartMaximalCodeBuffer();
  }

  // Initialize the CPU core signal handlers & DispatcherConfig
  Dispatcher = FEXCore::CPU::Dispatcher::Create(this);

  // Set up the SignalDelegator config since core is initialized.
  SignalDelegation->SetConfig(Dispatcher->MakeSignalDelegatorConfig());

  if (Config.GdbServer) {
    // If gdbserver is enabled then this needs to be enabled.
    Config.NeedsPendingInterruptFaultCheck = true;
  }

  if constexpr (BLOCK_DEBUGGING) {
    // If the developer wants to do any single-stepping points or watch points.
    // Add them here.
    //
    // eg:
    // BlockDebuggerTracker.AllTargetSingleStep();
    // BlockDebuggerTracker.AddSingleStepTarget(0x14000'0000ULL);
    // BlockDebuggerTracker.AddWriteWatchPoint(0x420BA5ED);
  }

  return true;
}

void ContextImpl::HandleCallback(FEXCore::Core::InternalThreadState* Thread, uint64_t RIP) {
  static_cast<ContextImpl*>(Thread->CTX)->Dispatcher->ExecuteJITCallback(Thread->CurrentFrame, RIP);
}

void ContextImpl::ExecuteThread(FEXCore::Core::InternalThreadState* Thread) {
  // Update the thread pointer for Thunk return to the latest.
  Thread->CurrentFrame->Pointers.ThunkCallbackRet = SignalDelegation->GetThunkCallbackRET();

  Dispatcher->ExecuteDispatch(Thread->CurrentFrame);

  // If it is the parent thread that died then just leave
  // TODO: This doesn't make sense when the parent thread doesn't outlive its children
}

void ContextImpl::InitializeCompiler(FEXCore::Core::InternalThreadState* Thread) {
  Thread->OpDispatcher = fextl::make_unique<FEXCore::IR::OpDispatchBuilder>(this, Thread);
  Thread->OpDispatcher->SetMultiblock(Config.Multiblock);
  Thread->LookupCache = fextl::make_unique<FEXCore::LookupCache>(this);
  Thread->FrontendDecoder = fextl::make_unique<FEXCore::Frontend::Decoder>(Thread);
  Thread->PassManager = fextl::make_unique<FEXCore::IR::PassManager>(this);

  Thread->CurrentFrame->State.L1Pointer = Thread->LookupCache->GetL1Pointer();
  Thread->CurrentFrame->State.L1Mask = Thread->LookupCache->GetScaledL1PointerMask();

  Thread->CurrentFrame->Pointers.L2Pointer = Thread->LookupCache->GetPagePointer();

  Dispatcher->InitThreadPointers(Thread);

  // Create CPU backend
  Thread->CPUBackend = FEXCore::CPU::CreateArm64JITCore(this, Thread);

  // We finalize *after* the CPU backend is initialized, as the CPU backend will
  // provide necessary register information to the register allocation pass.
  Thread->PassManager->Finalize();
}

FEXCore::Core::InternalThreadState* ContextImpl::CreateThread(const FEXCore::Core::CPUState* NewThreadState) {
  FEXCore::Core::InternalThreadState* Thread = new FEXCore::Core::InternalThreadState {
    .CTX = this,
  };
  FEXCore::Allocator::VirtualName("FEXMem_ThreadState", Thread, sizeof(*Thread));

  // Copy over the new thread state to the new object
  if (NewThreadState) {
    memcpy(&Thread->CurrentFrame->State, NewThreadState, sizeof(FEXCore::Core::CPUState));
  }

  // Set up the thread manager state
  Thread->CurrentFrame->Thread = Thread;

  InitializeCompiler(Thread);

  Thread->CurrentFrame->State.DeferredSignalRefCount.Store(0);

  if (Config.BlockJITNaming() || Config.GlobalJITNaming() || Config.LibraryJITNaming()) {
    // Allocate a JIT symbol buffer only if enabled.
    Thread->SymbolBuffer = JITSymbols::AllocateBuffer();
  }

  return Thread;
}

void ContextImpl::DestroyThread(FEXCore::Core::InternalThreadState* Thread) {
  FEXCore::Allocator::VirtualProtect(&Thread->InterruptFaultPage, sizeof(Thread->InterruptFaultPage),
                                     Allocator::ProtectOptions::Read | Allocator::ProtectOptions::Write);
  delete Thread;
}

#ifndef _WIN32
void ContextImpl::UnlockAfterFork(FEXCore::Core::InternalThreadState* LiveThread, bool Child) {
  DiskCache.UnlockAfterFork(LiveThread, Child);
  Allocator::UnlockAfterFork(LiveThread, Child);

  Profiler::PostForkAction(Child);
  if (Child) {
    if (CodeMapWriter) {
      CodeMapWriter->ResetAfterFork();
    }

    CodeInvalidationMutex.StealAndDropActiveLocks();
    if (Config.StrictInProcessSplitLocks) {
      StrictSplitLockMutex.Reset();
    }
  } else {
    CodeInvalidationMutex.unlock();
    if (Config.StrictInProcessSplitLocks) {
      StrictSplitLockMutex.Reset();
    }
  }
}

void ContextImpl::LockBeforeFork(FEXCore::Core::InternalThreadState* Thread) {
  CodeInvalidationMutex.lock();
  Allocator::LockBeforeFork(Thread);
  if (Config.StrictInProcessSplitLocks) {
    StrictSplitLockMutex.lock();
  }

  DiskCache.LockBeforeFork(Thread);
}
#endif

void ContextImpl::OnCodeBufferAllocated(const fextl::shared_ptr<CPU::CodeBuffer>& Buffer) {
  if (Config.GlobalJITNaming()) {
    Symbols.RegisterJITSpace(Buffer->GetBufferBase(), Buffer->TotalAllocationSize());
  }

  {
    std::scoped_lock lk {CodeBufferListLock};
    CodeBufferList.emplace_back(Buffer);
  }
}

void ContextImpl::ClearCodeCache(FEXCore::Core::InternalThreadState* Thread, bool NewCodeBuffer) {
  FEXCORE_PROFILE_INSTANT("ClearCodeCache");

  if (NewCodeBuffer) {
    // Allocate new CodeBuffer + L3 LookupCache and clear L1+L2 caches
    Thread->CPUBackend->ClearCache();
  } else {
    // Clear L1+L2 cache of this thread, and clear L3 cache across any threads using it
    auto lk = Thread->LookupCache->AcquireWriteLock();
    Thread->LookupCache->ClearCache(lk);
  }
  Allocator::VirtualDontNeed(Thread->CallRetStackBase, FEXCore::Core::InternalThreadState::CALLRET_STACK_SIZE);
}

static void IRDumper(FEXCore::Core::InternalThreadState* Thread, IR::IREmitter* IREmitter, uint64_t GuestRIP) {
  FEXCore::File::File FD = FEXCore::File::File::GetStdERR();
  fextl::ostringstream out;
  auto NewIR = IREmitter->ViewIR();
  FEXCore::IR::Dump(&out, &NewIR);
  fextl::fmt::print(FD, "IR-ShouldDump-{} 0x{:x}:\n{}\n@@@@@\n", NewIR.PostRA() ? "post" : "pre", GuestRIP, out.str());
}

bool ContextImpl::CheckIfBlockIsCacheable(FEXCore::Core::InternalThreadState& Thread, uint64_t GuestRIP, uint64_t MaxInst) {
  return Thread.FrontendDecoder->CheckIfCacheable(Thread, reinterpret_cast<const uint8_t*>(GuestRIP), GuestRIP, MaxInst);
}

ContextImpl::GenerateIRResult
ContextImpl::GenerateIR(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestRIP, bool ExtendedDebugInfo, uint64_t MaxInst) {
  FEXCORE_PROFILE_SCOPED("GenerateIR");

  Thread->OpDispatcher->ResetWorkingList();

  uint64_t TotalInstructions {0};
  uint64_t TotalInstructionsLength {0};

  bool HasCustomIR {};
  bool HasConstantCodeCheck {};

  bool WantsDiskCachePatching = DiskCache.IsReadingDiskCache() || DiskCache.IsWritingDiskCache();

  // Set again below for decoded code
  Thread->OpDispatcher->SetWriteBackVectorCacheEachInst(false);

  if (HasCustomIRHandlers.load(std::memory_order_relaxed)) {
    std::shared_lock lk(CustomIRMutex);
    auto Handler = CustomIRHandlers.find(GuestRIP);
    if (Handler != CustomIRHandlers.end()) {
      TotalInstructions = 1;
      TotalInstructionsLength = 1;
      Handler->second.Handler(GuestRIP, Thread->OpDispatcher.get());
      HasCustomIR = true;
    }
  }

  if (!HasCustomIR) {
    const auto* GuestCode = reinterpret_cast<const uint8_t*>(GuestRIP);

    Thread->FrontendDecoder->DecodeLoop(GuestCode);

    const auto* BlockInfo = Thread->FrontendDecoder->GetDecodedBlockInfo();
    const auto& CodeBlocks = BlockInfo->Blocks;

    Thread->OpDispatcher->BeginFunction(GuestRIP, &CodeBlocks, BlockInfo->TotalInstructionCount, BlockInfo->Is64BitMode,
                                        AreMonoHacksActive() && MonoBackpatcherBlock.load(std::memory_order_relaxed) == GuestRIP);
    Thread->OpDispatcher->SetWriteBackVectorCacheEachInst(BlockInfo->InWritableRange);

    const auto GPRSize = Thread->OpDispatcher->GetGPROpSize();

#ifdef ZYDIS_DISASSEMBLER
    const auto ZydisMachineMode = Config.Is64BitMode ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LEGACY_32;
    if (FEXCore::Config::Get_X86DISASSEMBLE()) {
      const uint64_t DecodedMin = Thread->FrontendDecoder->DecodedMinAddress;
      const uint64_t DecodedMax = Thread->FrontendDecoder->DecodedMaxAddress;
      LogMan::Msg::IFmt("Guest x86 Begin (RIP={:#x}, {:#x}-{:#x})", GuestRIP, DecodedMin, DecodedMax);
    }
#endif

    for (size_t j = 0; j < CodeBlocks.size(); ++j) {
      // Finalize lets the blocks that are left out leave for their address
      if (Thread->OpDispatcher->IsBufferNearlyFull()) {
        break;
      }

      const auto& Block = CodeBlocks[j];

      // Dispatch failures and invalid instructions terminate only the decoded
      // block that contains them. Other block targets in the same multiblock
      // compilation unit are independent entry paths.
      bool HadDispatchError {false};
      bool HadInvalidInst {false};

#ifdef ZYDIS_DISASSEMBLER
      if (FEXCore::Config::Get_X86DISASSEMBLE() && CodeBlocks.size() > 1) {
        LogMan::Msg::IFmt("  Block {} Entry={:#x} NumInsts={}", j, Block.Entry, Block.NumInstructions);
      }
#endif

      bool BlockInForceTSOValidRange = false;
      auto InstForceTSOIt = ForceTSOInstructions.end();
      if (ForceTSOValidRanges.Contains({Block.Entry, Block.Entry + Block.Size})) {
        if (auto It = ForceTSOInstructions.lower_bound(Block.Entry); It != ForceTSOInstructions.end() && *It < Block.Entry + Block.Size) {
          InstForceTSOIt = It;
          BlockInForceTSOValidRange = true;
        }
      }

      // Set the block entry point
      Thread->OpDispatcher->SetNewBlockIfChanged(Block.Entry);

      // Reset any block-specific state
      Thread->OpDispatcher->StartNewBlock();

      const uint64_t InstsInBlock = Block.NumInstructions;
      if (InstsInBlock == 0) {
        // Special case for an empty instruction block.
        Thread->OpDispatcher->ExitFunction(Thread->OpDispatcher->_InlineEntrypointOffset(GPRSize, Block.Entry - GuestRIP));
      }

      uint64_t BlockInstructionsLength {};
      for (size_t i = 0; i < InstsInBlock; ++i) {
        uint64_t InstAddress = Block.Entry + BlockInstructionsLength;
        const FEXCore::X86Tables::X86InstInfo* TableInfo {nullptr};
        const FEXCore::X86Tables::DecodedInst* DecodedInfo {nullptr};

        TableInfo = Block.DecodedInstructions[i].TableInfo;
        DecodedInfo = &Block.DecodedInstructions[i];

#ifdef ZYDIS_DISASSEMBLER
        if (FEXCore::Config::Get_X86DISASSEMBLE()) {
          const uint8_t* InstBytes = reinterpret_cast<const uint8_t*>(InstAddress);
          ZydisDisassembledInstruction ZydisInst;
          if (ZYAN_SUCCESS(ZydisDisassembleIntel(ZydisMachineMode, InstAddress, InstBytes, DecodedInfo->InstSize, &ZydisInst))) {
            LogMan::Msg::IFmt("    {:#x}: {}", InstAddress, ZydisInst.text);
          } else {
            LogMan::Msg::IFmt("    {:#x}: (decode failed, {} bytes)", InstAddress, DecodedInfo->InstSize);
          }
        }
#endif

        bool IsLocked = DecodedInfo->Flags & FEXCore::X86Tables::DecodeFlags::FLAG_LOCK;

        // Do a partial register cache flush before every instruction. This
        // prevents cross-instruction static register caching, while allowing
        // context load/stores to be optimized within a block. For the SRA
        // registers this is a blunt heuristic to make the register cache less
        // aggressive, as the current RA generates bad code in common cases with
        // tied registers otherwise.
        //
        // It is required for correctness for DF, though. A fault in the middle
        // of a block that resumes at the faulting instruction, such as inline
        // SMC, rebuilds the state with ReconstructThreadState (or SpillSRA on
        // Linux) from the SRA registers and the context, and DF is only in the
        // context once this flush has written it back.
        Thread->OpDispatcher->FlushRegisterCache(true);

        // A decode error, a fetch fault at the first byte and an instruction past the 15-byte length limit have InstSize 0,
        // as the length isn't known, which leaves no range to validate. A partial fetch fault keeps the bytes it could read.
        const bool ValidatesCode = (Config.SMCChecks == FEXCore::Config::CONFIG_SMC_FULL || Block.ForceFullSMCDetection) && DecodedInfo->InstSize;

        // A fault in ValidateCode is the instruction's fetch fault, which needs its RIP, see IsCodeValidationRead
        if (ExtendedDebugInfo || ValidatesCode || Thread->OpDispatcher->CanHaveSideEffects(TableInfo, DecodedInfo)) {
          Thread->OpDispatcher->RecordPendingVectors();
          Thread->OpDispatcher->_GuestOpcode(InstAddress - GuestRIP);
        }

        if (ValidatesCode) {
          auto ExistingCodePtr = reinterpret_cast<uint8_t*>(Block.Entry + BlockInstructionsLength);
          auto InstAddressReg = Thread->OpDispatcher->_EntrypointOffset(GPRSize, InstAddress - GuestRIP);

          // Fault-safe, as the decoder's reads are, see Decoder::FetchInstBytes. Bytes that went away since the decoder
          // read them count as changed, so the block drops itself here, and the next compile stops at them. So do bytes
          // that changed since the decode: the check has to be of the code the block was made from, and a page whose
          // writes don't fault, see ExecutableRangeInfo::ValidateCode, can change at any time.
          std::array<uint8_t, 16> Code;
          IR::Ref CodeChanged {};
          if (FEXCore::ArchHelpers::Arm64::FaultSafeCopy(Code.data(), ExistingCodePtr, DecodedInfo->InstSize) == DecodedInfo->InstSize &&
              Thread->FrontendDecoder->InstMatchesDecoded(InstAddress, {Code.data(), DecodedInfo->InstSize})) {
            auto Value = FEXCore::Utils::crc32(Code.data(), DecodedInfo->InstSize);
            auto CRC = WantsDiskCachePatching ?
                         Thread->OpDispatcher->_PatchableGuestCRC(IR::OpSize::i64Bit, Value, (int64_t)ExistingCodePtr, DecodedInfo->InstSize) :
                         Thread->OpDispatcher->Constant(Value);
            CodeChanged = Thread->OpDispatcher->_ValidateCode(CRC, InstAddressReg, DecodedInfo->InstSize);
          } else {
            CodeChanged = Thread->OpDispatcher->Constant(1);
            HasConstantCodeCheck = true;
          }

          auto InvalidateCodeCond = Thread->OpDispatcher->CondJump(CodeChanged);

          auto CurrentBlock = Thread->OpDispatcher->GetCurrentBlock();
          auto CodeWasChangedBlock = Thread->OpDispatcher->CreateNewCodeBlockAtEnd();
          Thread->OpDispatcher->SetTrueJumpTarget(InvalidateCodeCond, CodeWasChangedBlock);

          Thread->OpDispatcher->SetCurrentCodeBlock(CodeWasChangedBlock);
          Thread->OpDispatcher->StartNewBlock();

          // Generate a relocatable entry for invalidation purposes.
          auto EntryToInvalidate = Thread->OpDispatcher->_EntrypointOffset(GPRSize, 0);
          auto NewRIP = Thread->OpDispatcher->_EntrypointOffset(GPRSize, InstAddress - GuestRIP);
          // Invalidate and exit the function
          Thread->OpDispatcher->_ThreadRemoveCodeEntry(EntryToInvalidate, NewRIP);

          auto NextOpBlock = Thread->OpDispatcher->CreateNewCodeBlockAfter(CurrentBlock);

          Thread->OpDispatcher->SetFalseJumpTarget(InvalidateCodeCond, NextOpBlock);
          Thread->OpDispatcher->SetCurrentCodeBlock(NextOpBlock);
          Thread->OpDispatcher->StartNewBlock();
        }

        if (TableInfo && TableInfo->OpcodeDispatcher.OpDispatch) {
          auto Fn = TableInfo->OpcodeDispatcher.OpDispatch;
          Thread->OpDispatcher->ResetHandledLock();
          Thread->OpDispatcher->ResetDecodeFailure();
          IR::ForceTSOMode ForceTSO = IR::ForceTSOMode::NoOverride;
          if (BlockInForceTSOValidRange) {
            if (InstForceTSOIt != ForceTSOInstructions.end() && *InstForceTSOIt == InstAddress) {
              ForceTSO = IR::ForceTSOMode::ForceEnabled;
            } else {
              ForceTSO = IR::ForceTSOMode::ForceDisabled;
            }
          } else if (DecodedInfo->Flags & X86Tables::DecodeFlags::FLAG_FORCE_TSO) {
            ForceTSO = IR::ForceTSOMode::ForceEnabled;
          }

          Thread->OpDispatcher->SetForceTSO(ForceTSO);
          Thread->OpDispatcher->SetFollowingInstructions(DecodedInfo + 1, InstsInBlock - i - 1);
          std::invoke(Fn, Thread->OpDispatcher, DecodedInfo);
          if (Thread->OpDispatcher->HadDecodeFailure()) {
            HadDispatchError = true;
          } else {
            if (Thread->OpDispatcher->HasHandledLock() != IsLocked) {
              HadDispatchError = true;
              LogMan::Msg::EFmt("Missing LOCK HANDLER at 0x{:x}{{'{}'}}", InstAddress, TableInfo->Name ?: "UND");
            }
            BlockInstructionsLength += DecodedInfo->InstSize;
            TotalInstructionsLength += DecodedInfo->InstSize;
            ++TotalInstructions;

            // Walk InstForceTSOIt forward past the handled instruction
            InstForceTSOIt =
              std::find_if(InstForceTSOIt, ForceTSOInstructions.end(), [&](auto Val) { return Val >= Block.Entry + BlockInstructionsLength; });
          }
        } else {
          // Invalid instruction
          if (!BlockInstructionsLength) {
            // SMC can modify block contents and patch invalid instructions to valid ones inline.
            // End blocks upon encountering them and only emit an invalid opcode exception if there are no prior instructions in the block (that could have modified it to be valid).

            if (TableInfo) {
              LogMan::Msg::EFmt("Invalid or Unknown instruction: {} 0x{:x}", TableInfo->Name ?: "UND", Block.Entry - GuestRIP);
            }

            if (Block.BlockStatus == Frontend::Decoder::DecodedBlockStatus::BREAKPOINT_0 ||
                Block.BlockStatus == Frontend::Decoder::DecodedBlockStatus::BREAKPOINT_1 ||
                Block.BlockStatus == Frontend::Decoder::DecodedBlockStatus::BREAKPOINT_2 ||
                Block.BlockStatus == Frontend::Decoder::DecodedBlockStatus::BREAKPOINT_3) {
              Thread->OpDispatcher->BreakpointOp(DecodedInfo, FEXCore::ToUnderlying(Block.BlockStatus) -
                                                                FEXCore::ToUnderlying(Frontend::Decoder::DecodedBlockStatus::BREAKPOINT_0));
            } else if (Block.BlockStatus == Frontend::Decoder::DecodedBlockStatus::INVALID_INST ||
                       Block.BlockStatus == Frontend::Decoder::DecodedBlockStatus::BAD_RELOCATION) {
              Thread->OpDispatcher->InvalidOp(DecodedInfo);
            } else if (Block.BlockStatus == Frontend::Decoder::DecodedBlockStatus::UNIMPLEMENTED_INST) {
              Thread->OpDispatcher->UnimplementedOp(DecodedInfo);
            } else {
              Thread->OpDispatcher->NoExecOrPartialOp(DecodedInfo);
            }
          }

          HadInvalidInst = true;
        }

        const bool NeedsBlockEnd = (HadDispatchError && TotalInstructions > 0) ||
                                   (Thread->OpDispatcher->NeedsBlockEnder() && i + 1 == InstsInBlock) || HadInvalidInst;

        // If we had a dispatch error then leave early
        if (HadDispatchError && TotalInstructions == 0) {
          // Couldn't handle any instruction in op dispatcher
          Thread->OpDispatcher->DelayedDisownBuffer();
          return {std::nullopt, 0, 0, 0, 0};
        }

        // Long blocks of instructions that need a lot of IR, such as FNSAVE, end before their IR fills the buffer
        const bool OutOfRoom = i + 1 != InstsInBlock && Thread->OpDispatcher->IsBufferNearlyFull();

        if (NeedsBlockEnd || OutOfRoom) {
          // We had some instructions. Early exit
          Thread->OpDispatcher->ExitFunction(
            Thread->OpDispatcher->_InlineEntrypointOffset(GPRSize, Block.Entry + BlockInstructionsLength - GuestRIP));
          break;
        }


        if (Thread->OpDispatcher->FinishOp(DecodedInfo->PC + DecodedInfo->InstSize, i + 1 == InstsInBlock)) {
          break;
        }
      }
    }

#ifdef ZYDIS_DISASSEMBLER
    if (FEXCore::Config::Get_X86DISASSEMBLE()) {
      LogMan::Msg::IFmt("Guest x86 End");
    }
#endif

    Thread->OpDispatcher->Finalize();
  }

  Thread->FrontendDecoder->DelayedDisownBuffer();

  IR::IREmitter* IREmitter = Thread->OpDispatcher.get();

  auto ShouldDump = Thread->OpDispatcher->ShouldDumpIR();
  // Debug
  if (ShouldDump) {
    IRDumper(Thread, IREmitter, GuestRIP);
  }

  // Run the passmanager over the IR from the dispatcher
  Thread->PassManager->Run(IREmitter);

  // Debug
  if (ShouldDump) {
    IRDumper(Thread, IREmitter, GuestRIP);
  }

  return {
    .IRView = IREmitter->ViewIR(),
    .TotalInstructions = TotalInstructions,
    .TotalInstructionsLength = TotalInstructionsLength,
    .StartAddr = Thread->FrontendDecoder->DecodedMinAddress,
    .Length = Thread->FrontendDecoder->DecodedMaxAddress - Thread->FrontendDecoder->DecodedMinAddress,
    .NeedsAddGuestCodeRanges = !HasCustomIR,
    .HasConstantCodeCheck = HasConstantCodeCheck,
  };
}

ContextImpl::CompileCodeResult ContextImpl::CompileCode(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestRIP, uint64_t MaxInst) {
  if (SourcecodeResolver && Config.GDBSymbols()) {
    auto MappedSection = SyscallHandler->LookupExecutableFileSection(Thread, GuestRIP);
    if (MappedSection) {
      MappedSection->FileInfo.SourcecodeMap =
        SourcecodeResolver->GenerateMap(MappedSection->FileInfo.Filename, CodeMap::GetBaseFilename(MappedSection->FileInfo, false));
    }
  }

  // Generate IR + Meta Info
  auto [IRView, TotalInstructions, TotalInstructionsLength, StartAddr, Length, NeedsAddGuestCodeRanges, HasConstantCodeCheck] =
    GenerateIR(Thread, GuestRIP, Config.GDBSymbols() || Config.ExtendedDebugInfo(), MaxInst);
  if (!IRView) {
    Thread->FrontendDecoder->ValidateDisownedOrFree();
    Thread->OpDispatcher->ValidateDisownedOrFree();
    // OpDispatcher IR already released in this case.
    return {{}, nullptr, 0, 0, false};
  }

  // Attempt to get the CPU backend to compile this code
  // Re-check if another thread raced us in compiling this block.
  // We could lock CodeBufferWriteMutex earlier to prevent this from happening,
  // but this would increase lock contention. Redundant frontend runs aren't
  // as expensive and are easily reverted.
  if (MaxInst != 1) {
    if (auto Block = Thread->LookupCache->FindBlock(Thread, GuestRIP)) {
      // Raced to compile, release the OpDispatcher IR.
      Thread->OpDispatcher->DelayedDisownBuffer();
      Thread->FrontendDecoder->ValidateDisownedOrFree();
      Thread->OpDispatcher->ValidateDisownedOrFree();
      return {.CompiledCode = {.BlockBegin = reinterpret_cast<uint8_t*>(Block), .EntryPoints = {{GuestRIP, reinterpret_cast<uint8_t*>(Block)}}},
              .DebugData = nullptr,
              .StartAddr = 0,
              .Length = 0,
              .NeedsAddGuestCodeRanges = false};
    }
  }

  auto DebugData = fextl::make_unique<FEXCore::Core::DebugData>();

  // If the trap flag is set we generate single instruction blocks that each check to generate a single step exception.
  bool TFSet = Thread->CurrentFrame->State.flags[X86State::RFLAG_TF_RAW_LOC];

  auto CompiledCode = Thread->CPUBackend->EmitJITCode(GuestRIP, Length, TotalInstructions == 1, &*IRView, DebugData.get(), TFSet);

  // A call in this function can return to an entry point that was left out, but a lookup of its address must not find it: it
  // leaves for that address, and would run forever.
  for (const auto Address : Thread->OpDispatcher->GetLeftOutEntryPoints()) {
    CompiledCode.EntryPoints.erase(Address);
  }

  // Release the IR
  Thread->OpDispatcher->DelayedDisownBuffer();

  Thread->FrontendDecoder->ValidateDisownedOrFree();
  Thread->OpDispatcher->ValidateDisownedOrFree();
  return {
    .CompiledCode = std::move(CompiledCode),
    .DebugData = std::move(DebugData),
    .StartAddr = StartAddr,
    .Length = Length,
    .NeedsAddGuestCodeRanges = NeedsAddGuestCodeRanges,
    .HasConstantCodeCheck = HasConstantCodeCheck,
  };
}

uintptr_t ContextImpl::CompileBlock(FEXCore::Core::CpuStateFrame* Frame, uint64_t GuestRIP, uint64_t MaxInst) {
  if constexpr (BLOCK_DEBUGGING) {
    // Block debugging logic is hand-written and needs to be handled with care.
    // Force MaxInst to only be one in this case.
    MaxInst = 1;

    // If the entrypoint is part of the single step targets then single step it.
    if (BlockDebuggerTracker.IsSingleStepTarget(GuestRIP)) {
      return CompileSingleStep(Frame, GuestRIP);
    }
  }

  auto Thread = Frame->Thread;
  FEXCORE_PROFILE_SCOPED("CompileBlock");
  FEXCORE_PROFILE_ACCUMULATION(Thread, AccumulatedJITTime);

  static_cast<ContextImpl*>(Thread->CTX)->SyscallHandler->PreCompile();

  // Invalidate might take a unique lock on this, to guarantee that during invalidation no code gets compiled
  auto lk = GuardSignalDeferringSection<std::shared_lock>(CodeInvalidationMutex, Thread);

  // An attempt fails when the guest wrote to its code while it ran, and leaves the pages of that code trapped for
  // writes. The lock stays held, so no write fault can make them writable again before the next attempt has read them,
  // and that one only fails for code on other pages or for a page a guest syscall made writable meanwhile. The last
  // attempt isn't checked: where the frontend traps nothing, a guest that keeps writing would fail every one.
  static constexpr int MaxAttempts = 4;
  for (int Attempt = 1;; ++Attempt) {
    if (const auto HostCode = TryCompileBlock(Thread, GuestRIP, MaxInst, Attempt < MaxAttempts)) {
      return *HostCode;
    }
  }
}

bool ContextImpl::CanKeepBlock(FEXCore::Core::InternalThreadState* Thread, uint64_t MaxInst) const {
  const auto& State = Thread->CurrentFrame->State;
  return MaxInst == 0 && !State.flags[X86State::RFLAG_TF_RAW_LOC] && !State.Dr7 && !AreMonoHacksActive() &&
         !HasCustomIRHandlers.load(std::memory_order_relaxed) && !CodeCache.IsGeneratingCache;
}

uintptr_t ContextImpl::MapKeptBlock(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestRIP) {
  auto* Shared = Thread->LookupCache->Shared;
  // Only a compile moves the thread to the latest code buffer, and the old one lives as long as a thread uses it
  if (GetLatest()->LookupCache.get() != Shared) {
    return 0;
  }

  fextl::vector<fextl::shared_ptr<const KeptBlock>> Variants;
  {
    auto lk = Shared->AcquireReadLock();
    if (const auto It = Shared->KeptBlocks.find(GuestRIP); It != Shared->KeptBlocks.end()) {
      Variants = It->second.Blocks;
    }
  }

  // Fault-safe for the reason Decoder::FetchInstBytes is
  const auto CodeUnchanged = [](const KeptBlock& Block) {
    XXH3_state_t Hash;
    XXH3_128bits_reset(&Hash);
    std::array<uint8_t, 512> Bytes;
    for (auto [Address, Size] : Block.Code) {
      while (Size) {
        const auto Part = std::min<uint64_t>(Size, Bytes.size());
        if (FEXCore::ArchHelpers::Arm64::FaultSafeCopy(Bytes.data(), reinterpret_cast<const void*>(Address), Part) != Part) {
          return false;
        }
        XXH3_128bits_update(&Hash, Bytes.data(), Part);
        Address += Part;
        Size -= Part;
      }
    }
    return XXH128_isEqual(XXH3_128bits_digest(&Hash), Block.CodeHash) != 0;
  };

  // Whether a compile would find the ranges as the block's did. Asked before any read, as a compile does: a read of a
  // guard page uses up the guard, and the guest would never get its exception.
  const auto RangesUnchanged = [&](const KeptBlock& Block) {
    bool Writable = false;
    for (const auto& [Address, Size] : Block.Code) {
      for (auto Next = Address; Next < Address + Size;) {
        const auto Range = SyscallHandler->QueryGuestExecutableRange(Thread, Next);
        if (!Range.Size || Range.ValidateCode) {
          return false;
        }
        Writable |= Range.Writable;
        Next = std::min(Range.Base + Range.Size, (Next & FEXCore::Utils::FEX_PAGE_MASK) + FEXCore::Utils::FEX_PAGE_SIZE);
      }
    }
    return Writable == Block.InWritableRange;
  };

  for (auto& Block : Variants) {
    if (!RangesUnchanged(*Block) || !CodeUnchanged(*Block)) {
      continue;
    }

    const auto Addresses = Block->EntryPoints | std::views::keys;
    for (auto CodePage : Block->CodePages) {
      Thread->LookupCache->AddBlockExecutableRange(
        Thread, Addresses, CodePage, FEXCore::Utils::FEX_PAGE_SIZE,
        [&] { SyscallHandler->MarkGuestExecutableRange(Thread, CodePage, FEXCore::Utils::FEX_PAGE_SIZE); }, true);
    }
    // Now that writes fault. After a write in between, the compile that follows reads the code from the trapped pages.
    if (!CodeUnchanged(*Block)) {
      return 0;
    }

    {
      auto lk = Shared->AcquireWriteLock();
      FEXCore::Allocator::ScopedJITWrite JITWrite;
      fextl::vector<uint64_t> ReturnTargets;
      for (const auto& [_, Host] : Block->EntryPoints) {
        CPU::SetReturnTargetDropped(reinterpret_cast<uintptr_t>(Host), false);
        ReturnTargets.push_back(reinterpret_cast<uintptr_t>(Host));
      }
      CPU::FlushReturnTargets(ReturnTargets);
    }

    uintptr_t HostCode {};
    for (const auto& [Address, Host] : Block->EntryPoints) {
      Thread->LookupCache->AddBlockMapping(Thread, Address, Block->CodePages, Host);
      if (Address == GuestRIP) {
        HostCode = reinterpret_cast<uintptr_t>(Host);
      }
    }
    auto lk = Shared->AcquireWriteLock();
    Shared->KeepBlock(GuestRIP, std::move(Block), true, lk);
    return HostCode;
  }
  return 0;
}

void ContextImpl::KeepBlock(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestRIP,
                            const CPU::CPUBackend::CompiledCode& CompiledCode, fextl::vector<uint64_t> CodePages) {
  auto Code = Thread->FrontendDecoder->GetDecodedCode();
  if (!Code || CompiledCode.HasECExit) {
    return;
  }

  auto Block = fextl::make_shared<KeptBlock>(KeptBlock {
    .EntryPoints = {CompiledCode.EntryPoints.begin(), CompiledCode.EntryPoints.end()},
    .CodePages = std::move(CodePages),
    .Code = std::move(Code->Ranges),
    .CodeHash = XXH3_128bits(Code->Bytes.data(), Code->Bytes.size()),
    .InWritableRange = Thread->FrontendDecoder->GetDecodedBlockInfo()->InWritableRange,
  });
  auto lk = Thread->LookupCache->AcquireWriteLock();
  Thread->LookupCache->Shared->KeepBlock(GuestRIP, std::move(Block), false, lk);
}

void ContextImpl::ClearKeptBlocks() {
  std::scoped_lock lk {CodeBufferListLock};
  for (auto& Buffer : CodeBufferList) {
    if (auto Strong = Buffer.lock()) {
      Strong->LookupCache->ClearKeptBlocks(Strong->LookupCache->AcquireWriteLock());
    }
  }
}

std::optional<uintptr_t>
ContextImpl::TryCompileBlock(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestRIP, uint64_t MaxInst, bool CheckWritableCode) {
  // Is the code in the cache?
  // The backends only check L1 and L2, not L3
  if (auto HostCode = Thread->LookupCache->FindBlock(Thread, GuestRIP)) {
    return HostCode;
  }

  // The last attempt isn't checked, so it can't tell what its block was made from
  const bool KeepsBlock = CheckWritableCode && CanKeepBlock(Thread, MaxInst) && Thread->LookupCache->Shared->WantsKeptBlock(GuestRIP);
  if (KeepsBlock) {
    if (const auto HostCode = MapKeptBlock(Thread, GuestRIP)) {
      return HostCode;
    }
  }

  Thread->FrontendDecoder->SetupDecodeInstructionsAtEntry(Thread, GuestRIP, MaxInst, KeepsBlock);

  std::optional<ExecutableFileSectionInfo> Region = SyscallHandler->LookupExecutableFileSection(Thread, GuestRIP);
  std::optional<DiskCache::CodeHitData> Hit;
  std::optional<uint64_t> DiskCacheGuestCodeKey;
  {
    FEXCORE_PROFILE_ACCUMULATION(Thread, AccumulatedDiskCacheLookupTime);
    Hit = DiskCache.Lookup(Thread, Region, GuestRIP, DiskCacheGuestCodeKey);
    // A cached block need not check its instructions, so none runs from a page whose writes don't fault, see
    // ExecutableRangeInfo::ValidateCode
    if (Hit && std::ranges::any_of(Hit->GuestPages,
                                   [&](uint64_t Page) { return SyscallHandler->QueryGuestExecutableRange(Thread, Page).ValidateCode; })) {
      Hit.reset();
    }
    if (Hit && !DiskCache.IsValidating()) {
      auto LoadedCode = Thread->CPUBackend->LoadCachedCode(Hit->HostCode);
      if (LoadedCode.BlockBegin) {
        for (auto& CodePage : Hit->GuestPages) {
          Thread->LookupCache->AddBlockExecutableRange(Thread, Hit->EntryPointRIPs, CodePage, FEXCore::Utils::FEX_PAGE_SIZE, [&] {
            SyscallHandler->MarkGuestExecutableRange(Thread, CodePage, FEXCore::Utils::FEX_PAGE_SIZE);
          });
        }

        // A write that got in after Lookup copied the guest's code took no fault, as for a compile below
        if (CheckWritableCode && Hit->Writable && !DiskCache.GuestCodeUnchanged(GuestRIP, *Hit)) {
          for (auto CodePage : Hit->GuestPages) {
            SyscallHandler->MarkGuestExecutableRange(Thread, CodePage, FEXCore::Utils::FEX_PAGE_SIZE);
          }
          Thread->FrontendDecoder->DelayedDisownBuffer();
          Thread->FrontendDecoder->ValidateDisownedOrFree();
          Thread->OpDispatcher->ValidateDisownedOrFree();
          return std::nullopt;
        }

        LOGMAN_THROW_A_FMT(Hit->EntryPointRIPs.size() == Hit->EntryPointHostOffsets.size(), "Mismatched Disk Cache entrypoint pairs!");

        uintptr_t CachedHostCode = 0;
        for (size_t i = 0; i < Hit->EntryPointRIPs.size(); i++) {
          void* HostAddr = LoadedCode.BlockBegin + Hit->EntryPointHostOffsets[i];
          Thread->LookupCache->AddBlockMapping(Thread, Hit->EntryPointRIPs[i], Hit->GuestPages, HostAddr);
          if (Hit->EntryPointRIPs[i] == GuestRIP) {
            CachedHostCode = reinterpret_cast<uintptr_t>(HostAddr);
          }
        }

        LOGMAN_THROW_A_FMT(CachedHostCode != 0, "Couldn't find GuestRIP in Disk Cache entrypoints!");

        FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedDiskCacheHitCount, 1);
        Thread->FrontendDecoder->DelayedDisownBuffer();

        Thread->FrontendDecoder->ValidateDisownedOrFree();
        Thread->OpDispatcher->ValidateDisownedOrFree();
        return CachedHostCode;
      }
    }
    FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedDiskCacheMissCount, 1);
  }

  // Accumulate a JIT count now, as even if another thread raced us, it should count as a compile.
  FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedJITCount, 1);

  auto [CompiledCode, DebugData, StartAddr, Length, NeedsAddGuestCodeRanges, HasConstantCodeCheck] = CompileCode(Thread, GuestRIP, MaxInst);
  auto CodePtr = CompiledCode.EntryPoints[GuestRIP];
  if (CodePtr == nullptr) {
    return 0;
  } else if (!DebugData) {
    // DebugData wasn't populated, indicating another thread raced us for compiling this block
    return reinterpret_cast<uintptr_t>(CodePtr);
  }

  if (DiskCacheGuestCodeKey && Hit && DiskCache.IsValidating()) {
    DiskCache.Validate(*DiskCacheGuestCodeKey, *Hit, CompiledCode, Region);
  }

  // if this ever fires, we need to serialize the offset into disk cache
  LOGMAN_THROW_A_FMT(StartAddr == GuestRIP, "StartAddr offset from GuestRIP");

  // The core managed to compile the code.
  if (Config.BlockJITNaming()) {
    auto FragmentBasePtr = CompiledCode.BlockBegin;

    auto GuestRIPLookup = SyscallHandler->LookupExecutableFileSection(Thread, GuestRIP);

    if (DebugData->Subblocks.size()) {
      for (auto& Subblock : DebugData->Subblocks) {
        auto BlockBasePtr = FragmentBasePtr + Subblock.HostCodeOffset;
        if (GuestRIPLookup) {
          Symbols.Register(Thread->SymbolBuffer.get(), BlockBasePtr, CompiledCode.Size, GuestRIPLookup->FileInfo.Filename,
                           GuestRIP - GuestRIPLookup->FileStartVA);
        } else {
          Symbols.Register(Thread->SymbolBuffer.get(), BlockBasePtr, GuestRIP, Subblock.HostCodeSize);
        }
      }
    } else {
      if (GuestRIPLookup) {
        Symbols.Register(Thread->SymbolBuffer.get(), FragmentBasePtr, CompiledCode.Size, GuestRIPLookup->FileInfo.Filename,
                         GuestRIP - GuestRIPLookup->FileStartVA);
      } else {
        Symbols.Register(Thread->SymbolBuffer.get(), FragmentBasePtr, GuestRIP, CompiledCode.Size);
      }
    }
  }

  if (Config.LibraryJITNaming() || Config.GDBSymbols()) {
    auto MappedSection = SyscallHandler->LookupExecutableFileSection(Thread, GuestRIP);
    if (MappedSection) {
      if (Config.LibraryJITNaming()) {
        Symbols.RegisterNamedRegion(Thread->SymbolBuffer.get(), CodePtr, DebugData->HostCodeSize, MappedSection->FileInfo.Filename);
      }

      if (Config.GDBSymbols()) {
        GDBJITRegister(MappedSection->FileInfo, MappedSection->FileStartVA, GuestRIP, (uintptr_t)CodePtr, *DebugData);
      }
    }
  }

  fextl::vector<uint64_t> CodePages;

  if (NeedsAddGuestCodeRanges) {
    // Track in the guest to host map all entrypoints for all pages the compiled block touches, if any page didn't previously
    // contain code, inform the frontend so it can setup SMC detection.
    auto BlockInfo = Thread->FrontendDecoder->GetDecodedBlockInfo();
    CodePages.reserve(BlockInfo->CodePages.size());
    CodePages.insert(CodePages.end(), BlockInfo->CodePages.begin(), BlockInfo->CodePages.end());
    for (auto CodePage : BlockInfo->CodePages) {
      Thread->LookupCache->AddBlockExecutableRange(Thread, BlockInfo->EntryPoints, CodePage, FEXCore::Utils::FEX_PAGE_SIZE, [&] {
        SyscallHandler->MarkGuestExecutableRange(Thread, CodePage, FEXCore::Utils::FEX_PAGE_SIZE);
      });
    }

    // The frontend only traps writes to a page from here on. A write that got in after the decoder read the page took
    // no fault, so nothing invalidates a block compiled from the bytes before it: check that the decoder's bytes are
    // still there. A later write faults and waits for this compile before it invalidates the page.
    if (CheckWritableCode && BlockInfo->InWritableRange && !Thread->FrontendDecoder->WritableCodeUnchanged()) {
      // A page that held code already wasn't trapped above, and a guest syscall may have made it writable again, which
      // invalidates it only after this compile. So trap them all for the next attempt.
      for (auto CodePage : BlockInfo->CodePages) {
        SyscallHandler->MarkGuestExecutableRange(Thread, CodePage, FEXCore::Utils::FEX_PAGE_SIZE);
      }
      if (!CodeCache.IsGeneratingCache) {
        Thread->CPUBackend->ClearRelocations();
      }
      Thread->FrontendDecoder->ValidateDisownedOrFree();
      Thread->OpDispatcher->ValidateDisownedOrFree();
      return std::nullopt;
    }
  }

  // Disk Cache
  if (!CodeCache.IsGeneratingCache) {
    if (DiskCacheGuestCodeKey) {
      std::span<const FEXCore::CPU::Relocation> Relocations;
      if (DebugData && DebugData->Relocations) {
        Relocations = *DebugData->Relocations;
      }
      std::span<const uint8_t> GuestCode = {reinterpret_cast<const uint8_t*>(StartAddr), Length};
      const Frontend::Decoder::DecodedBlockInformation* BlockInfo =
        NeedsAddGuestCodeRanges ? Thread->FrontendDecoder->GetDecodedBlockInfo() : nullptr;
      DiskCache.Store(Thread, Region, GuestRIP, *DiskCacheGuestCodeKey, GuestCode, CompiledCode, Relocations, BlockInfo, HasConstantCodeCheck);
    }

    if (CodeMapWriter && Region && Region->FileStartVA != 0) {
      CodeMapWriter->AppendBlock(*Region, GuestRIP);
    }
  }

  // Insert to lookup cache
  for (auto [GuestAddr, HostAddr] : CompiledCode.EntryPoints) {
    Thread->LookupCache->AddBlockMapping(Thread, GuestAddr, CodePages, HostAddr);
  }
  if (KeepsBlock && NeedsAddGuestCodeRanges && !HasConstantCodeCheck) {
    KeepBlock(Thread, GuestRIP, CompiledCode, std::move(CodePages));
  }

  // Clear any relocations that might have been generated
  if (!CodeCache.IsGeneratingCache) {
    Thread->CPUBackend->ClearRelocations();
  }

  Thread->FrontendDecoder->ValidateDisownedOrFree();
  Thread->OpDispatcher->ValidateDisownedOrFree();

  return (uintptr_t)CodePtr;
}

uintptr_t ContextImpl::CompileSingleStep(FEXCore::Core::CpuStateFrame* Frame, uint64_t GuestRIP) {
  FEXCORE_PROFILE_SCOPED("CompileSingleStep");
  auto Thread = Frame->Thread;

  static_cast<ContextImpl*>(Thread->CTX)->SyscallHandler->PreCompile();

  // Invalidate might take a unique lock on this, to guarantee that during invalidation no code gets compiled
  auto lk = GuardSignalDeferringSection<std::shared_lock>(CodeInvalidationMutex, Thread);

  Thread->FrontendDecoder->SetupDecodeInstructionsAtEntry(Thread, GuestRIP, 1);
  auto [CompiledCode, DebugData, StartAddr, Length, _, _2] = CompileCode(Thread, GuestRIP, 1);
  auto CodePtr = CompiledCode.EntryPoints[GuestRIP];
  if (CodePtr == nullptr) {
    return 0;
  }

  // Clear any relocations that might have been generated
  Thread->CPUBackend->ClearRelocations();

  return (uintptr_t)CodePtr;
}

void ContextImpl::InvalidateCodeBuffersCodeRange(uint64_t Start, uint64_t Length) {
  FEXCORE_PROFILE_SCOPED("InvalidateCodeBuffersCodeRange");

  LOGMAN_THROW_A_FMT(CodeInvalidationMutex.try_lock() == false, "CodeInvalidationMutex needs to be unique_locked here");
  std::scoped_lock lk {CodeBufferListLock};
  auto it = CodeBufferList.begin();
  while (it != CodeBufferList.end()) {
    if (auto Strong = it->lock()) {
      Strong->LookupCache->InvalidateRange(Start, Length);
      it++;
    } else {
      it = CodeBufferList.erase(it);
    }
  }
}

void ContextImpl::InvalidateThreadCachedCodeRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Start, uint64_t Length) {
  LOGMAN_THROW_A_FMT(CodeInvalidationMutex.try_lock() == false, "CodeInvalidationMutex needs to be unique_locked here");

  // Ensures now-modified mappings aren't cached as being in their previous non-executable state.
  // Accessing FrontendDecoder is safe as the thread's code invalidation mutex must be locked here.
  Thread->FrontendDecoder->ResetExecutableRangeCache();

  if (Thread->LookupCache->InvalidateCacheRange(Start, Length)) {
    FEXCORE_PROFILE_SCOPED("InvalidateCallRet");

    // This may cause access violations in the thread on Windows as zeroing is not atomic, this is handled by the frontend
    Allocator::VirtualDontNeed(Thread->CallRetStackBase, FEXCore::Core::InternalThreadState::CALLRET_STACK_SIZE);
  }
}

void ContextImpl::ThreadRemoveCodeEntryFromJit(FEXCore::Core::CpuStateFrame* Frame, uint64_t GuestRIP) {
  static_cast<ContextImpl*>(Frame->Thread->CTX)->SyscallHandler->InvalidateGuestCodeRange(Frame->Thread, GuestRIP, 1);
}

std::optional<CustomIRResult>
ContextImpl::AddCustomIREntrypoint(uintptr_t Entrypoint, CustomIREntrypointHandler Handler, void* Creator, void* Data) {
  LOGMAN_THROW_A_FMT(Config.Is64BitMode || !(Entrypoint >> 32), "64-bit Entrypoint in 32-bit mode {:x}", Entrypoint);

  std::unique_lock lk(CustomIRMutex);

  auto InsertedIterator = CustomIRHandlers.emplace(Entrypoint, CustomIRHandlerEntry {Handler, Creator, Data});
  HasCustomIRHandlers = true;

  if (!InsertedIterator.second) {
    const auto& [fn, Creator, Data] = InsertedIterator.first->second;
    return CustomIRResult(Creator, Data);
  }

  return std::nullopt;
}

void ContextImpl::AddThunkTrampolineIRHandler(uintptr_t Entrypoint, uintptr_t GuestThunkEntrypoint) {
  LOGMAN_THROW_A_FMT(Entrypoint, "Tried to link null pointer address to guest function");
  LOGMAN_THROW_A_FMT(GuestThunkEntrypoint, "Tried to link address to null pointer guest function");
  if (!Config.Is64BitMode) {
    LOGMAN_THROW_A_FMT((Entrypoint >> 32) == 0, "Tried to link 64-bit address in 32-bit mode");
    LOGMAN_THROW_A_FMT((GuestThunkEntrypoint >> 32) == 0, "Tried to link 64-bit address in 32-bit mode");
  }

  LogMan::Msg::DFmt("Thunks: Adding guest trampoline from address {:#x} to guest function {:#x}", Entrypoint, GuestThunkEntrypoint);

  auto Result = AddCustomIREntrypoint(
    Entrypoint,
    [this, GuestThunkEntrypoint](uintptr_t Entrypoint, FEXCore::IR::IREmitter* emit) {
      auto IRHeader = emit->_IRHeader(emit->Invalid(), Entrypoint, 0, 0, 0, 0);
      auto Block = emit->CreateCodeNode(true, 0);
      IRHeader.first->Blocks = emit->WrapNode(Block);
      emit->SetCurrentCodeBlock(Block);

      const auto GPRSize = this->Config.Is64BitMode ? IR::OpSize::i64Bit : IR::OpSize::i32Bit;

      // Thunk entry-points don't get cached, don't need to be padded.
      if (GPRSize == IR::OpSize::i64Bit) {
        IR::Ref R = emit->_StoreRegister(emit->Constant(Entrypoint), GPRSize);
        R->Reg = IR::PhysicalRegister(IR::RegClass::GPRFixed, X86State::REG_R11).Raw;
      } else {
        emit->_StoreContextFPR(GPRSize, emit->_VCastFromGPR(IR::OpSize::i64Bit, IR::OpSize::i64Bit, emit->Constant(Entrypoint)),
                               offsetof(Core::CPUState, mm[0][0]));
      }
      emit->_ExitFunction(IR::OpSize::i64Bit, emit->Constant(GuestThunkEntrypoint), IR::BranchHint::None, emit->Invalid(), emit->Invalid());
    },
    ThunkHandler, (void*)GuestThunkEntrypoint);

  if (Result.has_value()) {
    if (Result->Creator != ThunkHandler) {
      ERROR_AND_DIE_FMT("Input address for AddThunkTrampoline is already linked by another module");
    }
    if (Result->Data != (void*)GuestThunkEntrypoint) {
      // NOTE: This may happen in Vulkan thunks if the Vulkan driver resolves two different symbols
      //       to the same function (e.g. vkGetPhysicalDeviceFeatures2/vkGetPhysicalDeviceFeatures2KHR)
      LogMan::Msg::EFmt("Input address for AddThunkTrampoline is already linked elsewhere");
    }
  }
}

void ContextImpl::AddForceTSOInformation(const IntervalList<uint64_t>& ValidRanges, fextl::set<uint64_t>&& Instructions) {
  LogMan::Throw::AFmt(CodeInvalidationMutex.try_lock() == false, "CodeInvalidationMutex needs to be unique_locked here");
  ForceTSOValidRanges.Insert(ValidRanges);
  ForceTSOInstructions.merge(std::move(Instructions));
  ClearKeptBlocks();
}

void ContextImpl::RemoveForceTSOInformation(uint64_t Address, uint64_t Size) {
  LogMan::Throw::AFmt(CodeInvalidationMutex.try_lock() == false, "CodeInvalidationMutex needs to be unique_locked here");

  if (ForceTSOValidRanges.Intersect({Address, Address + Size})) {
    ClearKeptBlocks();
  }
  ForceTSOValidRanges.Remove({Address, Address + Size});
  ForceTSOInstructions.erase(ForceTSOInstructions.lower_bound(Address), ForceTSOInstructions.upper_bound(Address + Size));
}

void ContextImpl::MarkMonoBackpatcherBlock(uint64_t BlockEntry) {
  MonoBackpatcherBlock.store(BlockEntry, std::memory_order_relaxed);
}

void ContextImpl::RemoveCustomIREntrypoint(FEXCore::Core::InternalThreadState* Thread, uintptr_t Entrypoint) {
  LOGMAN_THROW_A_FMT(Config.Is64BitMode || !(Entrypoint >> 32), "64-bit Entrypoint in 32-bit mode {:x}", Entrypoint);

  std::scoped_lock lk(CustomIRMutex);

  CustomIRHandlers.erase(Entrypoint);
  HasCustomIRHandlers = !CustomIRHandlers.empty();
  SyscallHandler->InvalidateGuestCodeRange(Thread, Entrypoint, 1);
}

void ContextImpl::MonoBackpatcherWrite(FEXCore::Core::CpuStateFrame* Frame, uint8_t Size, uint64_t Address, uint64_t Value) {
  auto Thread = Frame->Thread;
  auto CTX = static_cast<ContextImpl*>(Thread->CTX);
  {
    auto lk = GuardSignalDeferringSection(CTX->CodeInvalidationMutex, Thread);

    if (Size == 8) {
      *reinterpret_cast<uint64_t*>(Address) = Value;
    } else if (Size == 4) {
      *reinterpret_cast<uint32_t*>(Address) = Value;
    } else {
      ERROR_AND_DIE_FMT("Unexpected write size for backpatcher: {}", Size);
    }
  }

  CTX->SyscallHandler->InvalidateGuestCodeRange(Thread, Address, Size);
}

void ContextImpl::ConfigureAOTGen(FEXCore::Core::InternalThreadState* Thread, fextl::set<uint64_t>* ExternalBranches, uint64_t SectionMaxAddress) {
  Thread->FrontendDecoder->SetExternalBranches(ExternalBranches);
}
} // namespace FEXCore::Context
