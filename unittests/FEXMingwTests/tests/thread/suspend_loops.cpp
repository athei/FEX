// SPDX-License-Identifier: MIT

#include <catch2/catch_test_macros.hpp>

#include <bit>
#include <cstddef>
#include <cstdint>
#include <windows.h>

// SuspendThread stops a thread that runs emulated code only where the JIT checks for a suspend: at block entry and on
// backward branches. Each loop here is closed by a backward branch, mostly a conditional one that keeps the loop in one
// block, so the thread can only stop on that branch. The thread is suspended over and over while it runs, and has to
// stop inside the loop and still compute the right result.

#ifdef __x86_64__
#define ASM_CONV
#define ARG1 "rcx"
#define PC_OF(Context) (Context).Rip
#define PREFIX(x) _##x
#else
#define ASM_CONV fastcall
#define ARG1 "ecx"
#define PC_OF(Context) (Context).Eip
#define PREFIX(x) x
#endif

extern "C" {
// pause; cmp; je: the shape of `while (!Stop) _mm_pause();`.
__attribute__((naked, ASM_CONV)) void Spin(volatile LONG* Stop) {
  asm volatile(".global _SpinLoop\n"
               "_SpinLoop:\n"
               "pause\n"
               "cmp dword ptr [" ARG1 "], 0\n"
               "je _SpinLoop\n"
               ".global _SpinLoopEnd\n"
               "_SpinLoopEnd:\n"
               "ret\n");
}

// Counts down with dec and jnz.
__attribute__((naked, ASM_CONV)) uint32_t CountDecJnz(size_t Count) {
  asm volatile("xor eax, eax\n"
               ".global _DecJnzLoop\n"
               "_DecJnzLoop:\n"
               "inc eax\n"
               "dec " ARG1 "\n"
               "jnz _DecJnzLoop\n"
               ".global _DecJnzLoopEnd\n"
               "_DecJnzLoopEnd:\n"
               "ret\n");
}

// Counts down with LOOP, which decrements the counter before it branches.
__attribute__((naked, ASM_CONV)) uint32_t CountLoop(size_t Count) {
  asm volatile("xor eax, eax\n"
               ".global _LoopLoop\n"
               "_LoopLoop:\n"
               "inc eax\n"
               "loop _LoopLoop\n"
               ".global _LoopLoopEnd\n"
               "_LoopLoopEnd:\n"
               "ret\n");
}

// Counts down in a loop that a jz leaves and a jmp closes.
__attribute__((naked, ASM_CONV)) uint32_t CountJmp(size_t Count) {
  asm volatile("xor eax, eax\n"
               ".global _JmpLoop\n"
               "_JmpLoop:\n"
               "inc eax\n"
               "dec " ARG1 "\n"
               "jz _JmpLoopEnd\n"
               "jmp _JmpLoop\n"
               ".global _JmpLoopEnd\n"
               "_JmpLoopEnd:\n"
               "ret\n");
}

struct X87Sum {
  uint32_t Count;
  float Step;
  float Result;
  uint32_t Iterations;
  uint16_t SavedFCW;
  uint16_t FCW;
};
static_assert(offsetof(X87Sum, Step) == 4 && offsetof(X87Sum, Result) == 8 && offsetof(X87Sum, Iterations) == 12 &&
              offsetof(X87Sum, SavedFCW) == 16 && offsetof(X87Sum, FCW) == 18);

// Adds Step to 0 Count times with fadd under 24-bit precision control, in a loop closed by dec and jnz. With FEX's
// reduced x87 precision the block has one copy of its code per precision, and the loop branches back into its copy.
__attribute__((naked, ASM_CONV)) void SumX87(X87Sum* Sum) {
  asm volatile("fnstcw word ptr [" ARG1 " + 16]\n"
               "mov ax, word ptr [" ARG1 " + 16]\n"
               "and ax, 0xfcff\n"
               "mov word ptr [" ARG1 " + 18], ax\n"
               "fldcw word ptr [" ARG1 " + 18]\n"
               "mov edx, dword ptr [" ARG1 "]\n"
               "xor eax, eax\n"
               "fld dword ptr [" ARG1 " + 4]\n"
               "fldz\n"
               ".global _X87Loop\n"
               "_X87Loop:\n"
               "fadd st(0), st(1)\n"
               "inc eax\n"
               "dec edx\n"
               "jnz _X87Loop\n"
               ".global _X87LoopEnd\n"
               "_X87LoopEnd:\n"
               "fstp dword ptr [" ARG1 " + 8]\n"
               "fstp st(0)\n"
               "mov dword ptr [" ARG1 " + 12], eax\n"
               "fldcw word ptr [" ARG1 " + 16]\n"
               "ret\n");
}

extern void* PREFIX(SpinLoop);
extern void* PREFIX(SpinLoopEnd);
extern void* PREFIX(DecJnzLoop);
extern void* PREFIX(DecJnzLoopEnd);
extern void* PREFIX(LoopLoop);
extern void* PREFIX(LoopLoopEnd);
extern void* PREFIX(JmpLoop);
extern void* PREFIX(JmpLoopEnd);
extern void* PREFIX(X87Loop);
extern void* PREFIX(X87LoopEnd);
extern void* PREFIX(RepScasInst);
extern void* PREFIX(RepCmpsInst);
}

namespace {
struct ScanResult {
  uint8_t* Dest;
  size_t Count;
  bool ZF;
};

struct CompareResult {
  uint8_t* Src;
  uint8_t* Dest;
  size_t Count;
  bool ZF;
  bool CF;
};

__attribute__((noinline)) ScanResult RepneScasb(uint8_t* Dest, size_t Count, uint8_t Value) {
  bool ZF;
  asm volatile(".global _RepScasInst\n"
               "_RepScasInst:\n"
               "repne scasb\n"
               : "+D"(Dest), "+c"(Count), "=@ccz"(ZF)
               : "a"(Value)
               : "memory");
  return {Dest, Count, ZF};
}

__attribute__((noinline)) CompareResult RepeCmpsb(uint8_t* Src, uint8_t* Dest, size_t Count) {
  bool ZF, CF;
  asm volatile(".global _RepCmpsInst\n"
               "_RepCmpsInst:\n"
               "repe cmpsb\n"
               : "+S"(Src), "+D"(Dest), "+c"(Count), "=@ccz"(ZF), "=@ccc"(CF)
               :
               : "memory");
  return {Src, Dest, Count, ZF, CF};
}

struct SuspendCounts {
  size_t Suspends;
  size_t InLoop;
};

// Suspends Thread, reads its context and resumes it until it exits. Counts the stops with the PC in [Begin, End).
SuspendCounts SuspendUntilExit(HANDLE Thread, size_t Begin, size_t End) {
  SuspendCounts Counts {};
  while (WaitForSingleObject(Thread, 0) == WAIT_TIMEOUT) {
    if (SuspendThread(Thread) == static_cast<DWORD>(-1)) {
      break;
    }
    CONTEXT Context {};
    Context.ContextFlags = CONTEXT_CONTROL;
    const bool Read = GetThreadContext(Thread, &Context);
    ResumeThread(Thread);
    if (!Read) {
      break;
    }
    ++Counts.Suspends;
    const size_t PC = PC_OF(Context);
    if (PC >= Begin && PC < End) {
      ++Counts.InLoop;
    }
    Sleep(1);
  }
  return Counts;
}

size_t Addr(void* Symbol) {
  return reinterpret_cast<size_t>(Symbol);
}

// Iterations of the counting loops: some hundred milliseconds of work.
constexpr size_t LoopIterations = 200'000'000;
// Iterations and step of the x87 sum. The step is not exact in binary, so every add rounds.
constexpr uint32_t X87Iterations = 100'000'000;
constexpr float X87Step = 0.1f;
// Bytes REP SCASB and CMPSB go through.
constexpr size_t RepBytes = 64 * 1024 * 1024;
// Where the scan and the compare stop, from the end of the buffer.
constexpr size_t RepStopFromEnd = 5;

volatile LONG SpinStop;
uint32_t CountResult;
ScanResult ScanOut;
CompareResult CompareOut;
uint8_t* BufferA;
uint8_t* BufferB;

DWORD WINAPI SpinThread(void*) {
  Spin(&SpinStop);
  return 0;
}

DWORD WINAPI DecJnzThread(void*) {
  CountResult = CountDecJnz(LoopIterations);
  return 0;
}

DWORD WINAPI LoopThread(void*) {
  CountResult = CountLoop(LoopIterations);
  return 0;
}

DWORD WINAPI JmpThread(void*) {
  CountResult = CountJmp(LoopIterations);
  return 0;
}

X87Sum X87Out;

DWORD WINAPI X87Thread(void*) {
  SumX87(&X87Out);
  return 0;
}

DWORD WINAPI ScasThread(void*) {
  ScanOut = RepneScasb(BufferA, RepBytes, 1);
  return 0;
}

DWORD WINAPI CmpsThread(void*) {
  CompareOut = RepeCmpsb(BufferA, BufferB, RepBytes);
  return 0;
}
} // namespace

TEST_CASE("Suspend in a jcc spin loop") {
  SpinStop = 0;
  HANDLE Thread = CreateThread(nullptr, 0, SpinThread, nullptr, 0, nullptr);
  REQUIRE(Thread);
  Sleep(100);

  REQUIRE(SuspendThread(Thread) == 0);
  CONTEXT Context {};
  Context.ContextFlags = CONTEXT_CONTROL;
  REQUIRE(GetThreadContext(Thread, &Context));
  const size_t PC = PC_OF(Context);
  CHECK(PC >= Addr(&PREFIX(SpinLoop)));
  CHECK(PC < Addr(&PREFIX(SpinLoopEnd)));

  SpinStop = 1;
  REQUIRE(ResumeThread(Thread) == 1);
  REQUIRE(WaitForSingleObject(Thread, 5000) == WAIT_OBJECT_0);
  CloseHandle(Thread);
}

TEST_CASE("Suspend in a dec and jnz loop") {
  HANDLE Thread = CreateThread(nullptr, 0, DecJnzThread, nullptr, 0, nullptr);
  REQUIRE(Thread);

  const auto Counts = SuspendUntilExit(Thread, Addr(&PREFIX(DecJnzLoop)), Addr(&PREFIX(DecJnzLoopEnd)));
  CloseHandle(Thread);
  INFO("Suspends: " << Counts.Suspends << ", in the loop: " << Counts.InLoop);
  CHECK(Counts.InLoop > 0);
  CHECK(CountResult == LoopIterations);
}

TEST_CASE("Suspend in a LOOP loop") {
  HANDLE Thread = CreateThread(nullptr, 0, LoopThread, nullptr, 0, nullptr);
  REQUIRE(Thread);

  const auto Counts = SuspendUntilExit(Thread, Addr(&PREFIX(LoopLoop)), Addr(&PREFIX(LoopLoopEnd)));
  CloseHandle(Thread);
  INFO("Suspends: " << Counts.Suspends << ", in the loop: " << Counts.InLoop);
  CHECK(Counts.InLoop > 0);
  // A stop that resumed the LOOP after its decrement would leave out an iteration.
  CHECK(CountResult == LoopIterations);
}

TEST_CASE("Suspend in a jmp loop") {
  HANDLE Thread = CreateThread(nullptr, 0, JmpThread, nullptr, 0, nullptr);
  REQUIRE(Thread);

  const auto Counts = SuspendUntilExit(Thread, Addr(&PREFIX(JmpLoop)), Addr(&PREFIX(JmpLoopEnd)));
  CloseHandle(Thread);
  INFO("Suspends: " << Counts.Suspends << ", in the loop: " << Counts.InLoop);
  CHECK(Counts.InLoop > 0);
  CHECK(CountResult == LoopIterations);
}

TEST_CASE("Suspend in an x87 loop with 24-bit precision") {
  X87Sum Reference {X87Iterations, X87Step};
  SumX87(&Reference);
  REQUIRE(Reference.Iterations == X87Iterations);

  X87Out = {X87Iterations, X87Step};
  HANDLE Thread = CreateThread(nullptr, 0, X87Thread, nullptr, 0, nullptr);
  REQUIRE(Thread);

  const auto Counts = SuspendUntilExit(Thread, Addr(&PREFIX(X87Loop)), Addr(&PREFIX(X87LoopEnd)));
  CloseHandle(Thread);
  INFO("Suspends: " << Counts.Suspends << ", in the loop: " << Counts.InLoop);
  CHECK(Counts.InLoop > 0);
  CHECK(X87Out.Iterations == X87Iterations);
  // The same rounding on every add gives the same bits.
  CHECK(std::bit_cast<uint32_t>(X87Out.Result) == std::bit_cast<uint32_t>(Reference.Result));
}

TEST_CASE("Suspend in REPNE SCASB") {
  BufferA = static_cast<uint8_t*>(VirtualAlloc(nullptr, RepBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
  REQUIRE(BufferA);
  BufferA[RepBytes - RepStopFromEnd] = 1;

  HANDLE Thread = CreateThread(nullptr, 0, ScasThread, nullptr, 0, nullptr);
  REQUIRE(Thread);

  const auto Inst = Addr(&PREFIX(RepScasInst));
  const auto Counts = SuspendUntilExit(Thread, Inst, Inst + 1);
  CloseHandle(Thread);
  INFO("Suspends: " << Counts.Suspends << ", in the scan: " << Counts.InLoop);
  CHECK(Counts.InLoop > 0);
  CHECK(ScanOut.Dest == BufferA + RepBytes - RepStopFromEnd + 1);
  CHECK(ScanOut.Count == RepStopFromEnd - 1);
  CHECK(ScanOut.ZF);
  VirtualFree(BufferA, 0, MEM_RELEASE);
}

TEST_CASE("Suspend in REPE CMPSB") {
  BufferA = static_cast<uint8_t*>(VirtualAlloc(nullptr, RepBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
  BufferB = static_cast<uint8_t*>(VirtualAlloc(nullptr, RepBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
  REQUIRE(BufferA);
  REQUIRE(BufferB);
  BufferB[RepBytes - RepStopFromEnd] = 1;

  HANDLE Thread = CreateThread(nullptr, 0, CmpsThread, nullptr, 0, nullptr);
  REQUIRE(Thread);

  const auto Inst = Addr(&PREFIX(RepCmpsInst));
  const auto Counts = SuspendUntilExit(Thread, Inst, Inst + 1);
  CloseHandle(Thread);
  INFO("Suspends: " << Counts.Suspends << ", in the compare: " << Counts.InLoop);
  CHECK(Counts.InLoop > 0);
  CHECK(CompareOut.Src == BufferA + RepBytes - RepStopFromEnd + 1);
  CHECK(CompareOut.Dest == BufferB + RepBytes - RepStopFromEnd + 1);
  CHECK(CompareOut.Count == RepStopFromEnd - 1);
  // 0 - 1 borrows.
  CHECK(!CompareOut.ZF);
  CHECK(CompareOut.CF);
  VirtualFree(BufferA, 0, MEM_RELEASE);
  VirtualFree(BufferB, 0, MEM_RELEASE);
}
