// SPDX-License-Identifier: MIT
#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>

#ifdef _M_ARM64EC
struct _MEMORY_BASIC_INFORMATION;

/**
 * FEX's own reservations of address space, which an x64 program sees in its memory queries. A program that reads all
 * committed memory it finds faults when FEX takes such memory back between the query and the read, so its queries report
 * FEX's memory as reserved. A 32-bit program needs none of this: FEX's memory is above 4GB there, which its queries
 * don't reach.
 */
namespace FEX::Windows::Reservations {
void Add(const void* Base, size_t Size);

/**
 * Lives from before an allocation that commits RWX memory in one step until after its Add. Meanwhile a query takes a
 * committed RWX region that ends an unknown reservation of exactly this size for a part of this one. So a reservation of
 * the program is reported wrong only if it has the size of a code buffer FEX allocates at that moment.
 */
class ScopedAnnouncement final {
public:
  explicit ScopedAnnouncement(size_t Size);
  ~ScopedAnnouncement();
  ScopedAnnouncement(const ScopedAnnouncement&) = delete;
  ScopedAnnouncement& operator=(const ScopedAnnouncement&) = delete;

private:
  std::atomic<uint64_t>* Slot {};
};

// Does nothing if no reservation at Base was added
void Remove(const void* Base);

// Changes the result of a query of one of these reservations to a reserved region up to the reservation's end
void Hide(_MEMORY_BASIC_INFORMATION& Info);
} // namespace FEX::Windows::Reservations
#endif
