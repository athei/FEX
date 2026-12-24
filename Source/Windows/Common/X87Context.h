// SPDX-License-Identifier: MIT
#pragma once

#include <bit>
#include <cstdint>
#include <cstring>
#include <iterator>

/**
 * The x87 registers as a Windows context has them, as FXSAVE stores them: from ST(0) on, each an 80-bit float.
 *
 * FEX keeps them by physical number. With reduced precision x87 a register is a 64-bit float, with the integer that FILD
 * loaded in the upper half as long as the float is the conversion of it, and an MMX write leaves its 64 bits as they are,
 * with 0xffff in the upper half.
 */
namespace FEX::Windows::X87Context {
using Register = uint64_t[2];
using RegisterFile = Register[8];

constexpr uint64_t IntegerBit = 1ULL << 63;
constexpr uint64_t DoubleSign = 1ULL << 63;
constexpr uint64_t DoubleInfinity = 0x7ffULL << 52;
constexpr uint64_t DoubleQuiet = 1ULL << 51;
constexpr uint64_t MMXUpper = 0xffff;

/**
 * @brief Packs Mantissa * 2^(Exponent - 63) into a 64-bit float.
 *
 * @param Mantissa Has bit 63 set
 * @param Rounding The rounding control of the x87 control word
 */
constexpr uint64_t PackDouble(bool Sign, int32_t Exponent, uint64_t Mantissa, uint32_t Rounding) {
  const uint64_t SignBit = Sign ? DoubleSign : 0;
  const bool AwayFromZero = Rounding == (Sign ? 1 : 2);
  if (Exponent > 1023) {
    return SignBit | (Rounding == 0 || AwayFromZero ? DoubleInfinity : DoubleInfinity - 1);
  }

  const int32_t Biased = Exponent + 1023;
  const uint32_t Shift = Biased > 0 ? 11 : 12 - Biased;
  const uint64_t Kept = Shift < 64 ? Mantissa >> Shift : 0;
  // What the shift drops, from bit 63 down. Below that only its being non-zero matters.
  const uint64_t Dropped = Shift < 64 ? Mantissa << (64 - Shift) : Shift == 64 ? Mantissa : 1;
  const bool NearestUp = Dropped > IntegerBit || (Dropped == IntegerBit && (Kept & 1));
  const bool Up = Rounding == 0 ? NearestUp : AwayFromZero && Dropped;
  // A carry out of the fraction goes into the exponent, up to infinity
  return SignBit | ((Biased > 0 ? static_cast<uint64_t>(Biased - 1) << 52 : 0) + Kept + Up);
}

constexpr uint64_t Magnitude(uint64_t Integer) {
  return Integer >> 63 ? 0 - Integer : Integer;
}

// Whether a 64-bit float can't hold the integer
constexpr bool NeedsExtended(uint64_t Integer) {
  const uint64_t Value = Magnitude(Integer);
  return Value && (Value >> std::countr_zero(Value)) >> 53;
}

/**
 * @brief Converts one register to its place in a context.
 */
constexpr void Store(Register& Out, const Register& Reg, uint32_t Rounding, bool Reduced) {
  if (!Reduced) {
    Out[0] = Reg[0];
    Out[1] = Reg[1] & 0xffff;
    return;
  }

  const uint64_t Bits = Reg[0];
  if (Reg[1] == MMXUpper && Bits != std::bit_cast<uint64_t>(65535.0)) {
    Out[0] = Bits;
    Out[1] = MMXUpper;
    return;
  }

  if (NeedsExtended(Reg[1])) {
    const uint64_t Value = Magnitude(Reg[1]);
    const bool Sign = Reg[1] >> 63;
    const int32_t Zeroes = std::countl_zero(Value);
    if (PackDouble(Sign, 63 - Zeroes, Value << Zeroes, Rounding) == Bits) {
      Out[0] = Value << Zeroes;
      Out[1] = (Sign ? 0x8000 : 0) | (16383 + 63 - Zeroes);
      return;
    }
  }

  const uint64_t Sign = Bits >> 63 << 15;
  const uint64_t Exponent = (Bits >> 52) & 0x7ff;
  const uint64_t Fraction = Bits & ((1ULL << 52) - 1);
  if (Exponent == 0x7ff) {
    Out[0] = IntegerBit | (Fraction << 11);
    Out[1] = Sign | 0x7fff;
  } else if (Exponent) {
    Out[0] = IntegerBit | (Fraction << 11);
    Out[1] = Sign | (Exponent - 1023 + 16383);
  } else if (Fraction) {
    // Fraction * 2^-1074, which is a normal number in 80 bits
    const int32_t Zeroes = std::countl_zero(Fraction);
    Out[0] = Fraction << Zeroes;
    Out[1] = Sign | (16383 + 63 - Zeroes - 1074);
  } else {
    Out[0] = 0;
    Out[1] = Sign;
  }
}

/**
 * @brief Converts one register from its place in a context.
 *
 * @param MMXInUse The state MMX instructions leave: TOP is 0 and no register is empty
 */
constexpr void Load(Register& Reg, const Register& In, uint32_t Rounding, bool Reduced, bool MMXInUse) {
  const uint64_t Mantissa = In[0];
  const uint64_t High = In[1] & 0xffff;
  if (!Reduced) {
    Reg[0] = Mantissa;
    Reg[1] = High;
    return;
  }

  // MMX contents look like a negative NaN or infinity. One that came from a 64-bit float has bit 63 set and the low 11 clear.
  if (High == MMXUpper && (MMXInUse || !(Mantissa & IntegerBit) || (Mantissa & 0x7ff))) {
    Reg[0] = Mantissa;
    Reg[1] = MMXUpper;
    return;
  }

  const bool Sign = High >> 15;
  const uint64_t SignBit = Sign ? DoubleSign : 0;
  const int32_t Exponent = High & 0x7fff;
  Reg[1] = 0;
  if (!Mantissa && !Exponent) {
    Reg[0] = SignBit;
  } else if (Exponent && !(Mantissa & IntegerBit)) {
    // Not a valid operand of any x87 instruction, which gives the default NaN
    Reg[0] = DoubleSign | DoubleInfinity | DoubleQuiet;
  } else if (Exponent == 0x7fff) {
    const uint64_t Fraction = Mantissa & ~IntegerBit;
    const uint64_t Payload = Fraction >> 11;
    Reg[0] = SignBit | DoubleInfinity | (Fraction && !Payload ? DoubleQuiet : Payload);
  } else {
    const int32_t Zeroes = std::countl_zero(Mantissa);
    const int32_t Unbiased = (Exponent ? Exponent : 1) - 16383 - Zeroes;
    Reg[0] = PackDouble(Sign, Unbiased, Mantissa << Zeroes, Rounding);
    // An integer that FILD can load, but a 64-bit float can't hold
    if (Unbiased >= 53 && Unbiased < 63 && (Mantissa & 0x7ff) && !(Mantissa << (Unbiased + 1))) {
      const uint64_t Value = Mantissa >> (63 - Unbiased);
      Reg[1] = Sign ? 0 - Value : Value;
    }
  }
}

// Runs twice for every system call. memcmp is ntdll's here, which compares byte by byte.
constexpr bool Equal(const RegisterFile& A, const RegisterFile& B) {
  uint64_t Difference {};
  for (size_t i = 0; i < std::size(A); ++i) {
    Difference |= (A[i][0] ^ B[i][0]) | (A[i][1] ^ B[i][1]);
  }
  return Difference == 0;
}

/**
 * @brief The registers a thread's state was last converted from, and what a context got for them.
 *
 * A register that comes back from a context as it went there gets its old contents, so a handler that changes nothing
 * changes nothing. And the WOW64 module copies the registers on every system call, where they are mostly unchanged.
 */
class Copy final {
public:
  // Returns the registers from ST(0) on
  RegisterFile& Store(const RegisterFile& Registers, uint32_t NewTop, uint16_t FCW, bool Reduced) {
    const uint32_t NewRounding = (FCW >> 10) & 3;
    if (NewTop != Top || NewRounding != Rounding || !Equal(Registers, Raw)) {
      memcpy(Raw, Registers, sizeof(Raw));
      Top = NewTop;
      Rounding = NewRounding;
      for (uint32_t i = 0; i < 8; ++i) {
        X87Context::Store(Image[i], Raw[(Top + i) & 7], Rounding, Reduced);
      }
    }
    return Image;
  }

  void Load(RegisterFile& Registers, const RegisterFile& Context, uint32_t NewTop, uint8_t AbridgedFTW, uint16_t FCW, bool Reduced) const {
    if (NewTop == Top && Equal(Context, Image)) {
      memcpy(Registers, Raw, sizeof(Raw));
      return;
    }

    const bool MMXInUse = NewTop == 0 && AbridgedFTW == 0xff;
    for (uint32_t i = 0; i < 8; ++i) {
      auto& Reg = Registers[(NewTop + i) & 7];
      if (Context[i][0] == Image[i][0] && (Context[i][1] & 0xffff) == Image[i][1]) {
        memcpy(Reg, Raw[(Top + i) & 7], sizeof(Reg));
      } else {
        X87Context::Load(Reg, Context[i], (FCW >> 10) & 3, Reduced, MMXInUse);
      }
    }
  }

private:
  RegisterFile Raw {};
  RegisterFile Image {};
  uint32_t Top {};
  uint32_t Rounding {};
};
} // namespace FEX::Windows::X87Context
