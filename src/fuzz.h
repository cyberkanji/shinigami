// ─────────────────────────────────────────────────────────────
// shinigami — IOCTL harvesting and mutation
//
// Two problems, one header.
//
// The IOCTL code space is 2^32 wide and a driver answers to a handful of
// values inside it. Guessing is hopeless, so the codes are lifted out of the
// driver's own comparisons before a single input is generated.
//
// The byte space is unbounded, so mutation is the usual havoc stack: bit
// flips, interesting integers, block insert/delete, splicing. The one addition
// that matters for drivers is pointer injection -- most of the interesting
// bugs live behind a field the handler treats as an address, so the mutator
// spends a large slice of its budget writing addresses into 8-byte-aligned
// slots, including addresses that deliberately just miss the mapped arena.
// ─────────────────────────────────────────────────────────────
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "input.h"
#include "pe.h"

// Scans executable sections for 32-bit immediates feeding a compare, keeps the
// ones whose device field names a FILE_DEVICE_*, and returns them sorted and
// deduplicated. This is a pattern scan, not a disassembler: it covers the
// encodings MSVC and clang actually emit for `if (code == CONST)` and for a
// `switch` lowered to a jump table.
//
// `devices` is the set of DeviceType values the driver passed to IoCreateDevice.
// When it is empty every plausible code is returned; when it is not, only codes
// whose device field matches survive, which is what turns a few hundred
// plausible-looking immediates into the handful of codes a driver answers to.
std::vector<std::uint32_t> harvestIoctls(const PeImage& image,
                                         std::size_t max_candidates = 256,
                                         const std::vector<std::uint32_t>& devices = {});

class Mutator {
 public:
  Mutator(std::uint64_t seed, std::vector<std::uint32_t> ioctl_pool);

  // Produces one input derived from `base`, optionally spliced with a random
  // member of `corpus`. The result is always structurally legal: a length that
  // fits the arena, and an IOCTL code that came from somewhere real.
  FuzzInput mutate(const FuzzInput& base, const std::vector<FuzzInput>& corpus);

  std::uint64_t draws() const { return draws_; }

 private:
  std::uint64_t next();
  std::uint64_t below(std::uint64_t bound);
  std::uint32_t interestingLength();
  std::uint64_t interestingWord();
  void chooseIoctl(FuzzInput& input);
  void applyOne(FuzzInput& input, const std::vector<FuzzInput>& corpus);

  std::uint64_t state_;
  std::vector<std::uint32_t> ioctls_;
  std::uint64_t draws_{0};
};
