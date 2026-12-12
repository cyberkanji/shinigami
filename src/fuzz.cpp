#include "fuzz.h"

#include <algorithm>
#include <cstring>
#include <iterator>
#include <unordered_set>

#include "harness.h"  // arena:: -- the addresses the mutator injects

namespace {

constexpr std::size_t kMaxInput = 4096;
constexpr std::uint32_t kMaxOutputLength = 0x10000;

std::uint32_t readU32(const std::vector<std::uint8_t>& data, std::size_t offset) {
  return static_cast<std::uint32_t>(data[offset]) |
         (static_cast<std::uint32_t>(data[offset + 1]) << 8) |
         (static_cast<std::uint32_t>(data[offset + 2]) << 16) |
         (static_cast<std::uint32_t>(data[offset + 3]) << 24);
}

// A value that is shaped like an IOCTL: the device field names a real device
// type, so the high half is not arbitrary code bytes that happen to line up.
bool looksLikeIoctl(std::uint32_t value) {
  const std::uint32_t device = ioctlDevice(value);
  if (device == 0 || device == 0xFFFF) return false;
  // FILE_DEVICE_* values past 0x4A are not allocated; anything above that is
  // almost certainly an address fragment or a stray constant.
  if (device > 0x00FF) return false;
  return true;
}

}  // namespace

std::vector<std::uint32_t> harvestIoctls(const PeImage& image, std::size_t max_candidates,
                                         const std::vector<std::uint32_t>& devices) {
  const bool restrict = !devices.empty();

  auto accept = [&](std::uint32_t value) {
    if (!looksLikeIoctl(value)) return false;
    if (!restrict) return true;
    const std::uint32_t device = ioctlDevice(value);
    for (std::uint32_t allowed : devices) {
      if (device == allowed) return true;
    }
    return false;
  };

  // One pool, not two. Classifying by opcode sounded tidy -- comparison
  // immediates are codes, unconditional moves are data -- but MSVC lowers a
  // dense `switch` on the IOCTL to `mov eax, imm32; sub; cmp; jmp [table]`, so
  // dropping the moves drops exactly the codes a jump-table dispatcher uses.
  // The dynamic pass decides what is real; this pass only has to not lose it.
  std::unordered_set<std::uint32_t> candidates;

  for (const PeSection& section : image.sections) {
    constexpr std::uint32_t kMemExecute = 0x20000000;
    if ((section.characteristics & kMemExecute) == 0) continue;
    if (section.raw_size < 8) continue;
    if (section.raw_pointer + section.raw_size > image.file.size()) continue;

    const std::uint8_t* code = image.file.data() + section.raw_pointer;
    const std::size_t size = section.raw_size;

    for (std::size_t i = 0; i + 4 < size; ++i) {
      const std::uint8_t opcode = code[i];
      std::size_t immediate = 0;

      switch (opcode) {
        case 0x3D:  // cmp eax, imm32
        case 0x2D:  // sub eax, imm32
        case 0xA9:  // test eax, imm32
        case 0x0D:  // or eax, imm32
          immediate = i + 1;
          break;
        default:
          break;
      }

      if (immediate == 0 && opcode == 0x81 && i + 1 < size) {
        const std::uint8_t modrm = code[i + 1];
        const std::uint8_t reg = static_cast<std::uint8_t>((modrm >> 3) & 0x07);
        if (modrm >= 0xC0 && (reg == 7 || reg == 5)) {
          immediate = i + 2;  // cmp r32, imm32 / sub r32, imm32
        } else if (modrm == 0x3D) {
          immediate = i + 6;  // cmp dword ptr [rip+disp32], imm32
        }
      }
      if (immediate == 0 && opcode >= 0xB8 && opcode <= 0xBF) {
        immediate = i + 1;  // mov r32, imm32
      }
      if (immediate == 0 && opcode == 0x41 && i + 1 < size && code[i + 1] >= 0xB8 &&
          code[i + 1] <= 0xBF) {
        immediate = i + 2;  // mov r8d..r15d, imm32
      }
      if (immediate == 0 && opcode == 0xC7 && i + 1 < size) {
        const std::uint8_t modrm = code[i + 1];
        if (modrm >= 0xC0 && (modrm & 0x38) == 0x00) {
          immediate = i + 2;  // mov r/m32, imm32
        }
      }

      // `lea r32, [reg - base]; cmp r32, span; jmp [table]` is how MSVC lowers a
      // dense switch, and the immediate is the *negated* base. beep.sys and the
      // test fixture both take this shape, so a scan that only reads positive
      // immediates misses the dispatcher it was written to find.
      if (opcode == 0x8D && i + 5 < size) {
        const std::uint8_t modrm = code[i + 1];
        const std::uint8_t mod = static_cast<std::uint8_t>(modrm >> 6);
        const std::uint8_t rm = static_cast<std::uint8_t>(modrm & 0x07);
        if (mod == 0x02 && rm != 0x04 && rm != 0x05) {
          const std::uint32_t displacement = readU32(image.file, section.raw_pointer + i + 2);
          const std::uint32_t base = 0u - displacement;
          if (accept(base)) candidates.insert(base);
        }
        continue;
      }
      if (immediate == 0) continue;
      if (immediate + 4 > size) continue;

      const std::uint32_t value = readU32(image.file, section.raw_pointer + immediate);
      if (accept(value)) candidates.insert(value);
    }
  }

  std::vector<std::uint32_t> codes(candidates.begin(), candidates.end());
  std::sort(codes.begin(), codes.end());

  // Thin per device instead of truncating the sorted list. Truncation keeps the
  // lowest device numbers -- a driver that names FILE_DEVICE_BEEP once in its
  // CRT could fill the whole budget and hide the FILE_DEVICE_* it actually
  // serves. Each device keeps an evenly spaced sample of its own codes, so a
  // wide scan stays wide.
  constexpr std::size_t kPerDevice = 16;
  std::vector<std::uint32_t> thinned;
  thinned.reserve(codes.size());
  for (std::size_t begin = 0; begin < codes.size();) {
    std::size_t end = begin;
    while (end < codes.size() && ioctlDevice(codes[end]) == ioctlDevice(codes[begin])) ++end;
    const std::size_t span = end - begin;
    if (span <= kPerDevice) {
      thinned.insert(thinned.end(), codes.begin() + static_cast<std::ptrdiff_t>(begin),
                     codes.begin() + static_cast<std::ptrdiff_t>(end));
    } else {
      const double step = static_cast<double>(span) / static_cast<double>(kPerDevice);
      for (std::size_t index = 0; index < kPerDevice; ++index) {
        const std::size_t at = begin + static_cast<std::size_t>(index * step);
        thinned.push_back(codes[std::min(at, end - 1)]);
      }
    }
    begin = end;
  }

  if (thinned.size() > max_candidates) thinned.resize(max_candidates);
  return thinned;
}
Mutator::Mutator(std::uint64_t seed, std::vector<std::uint32_t> ioctl_pool)
    : state_(seed == 0 ? 0x9E3779B97F4A7C15ull : seed), ioctls_(std::move(ioctl_pool)) {}

std::uint64_t Mutator::next() {
  // xorshift64*. Deterministic, cheap, and good enough: the corpus decides
  // which inputs survive, so the generator does not need a long period.
  state_ ^= state_ >> 12;
  state_ ^= state_ << 25;
  state_ ^= state_ >> 27;
  ++draws_;
  return state_ * 0x2545F4914F6CDD1Dull;
}

std::uint64_t Mutator::below(std::uint64_t bound) {
  if (bound == 0) return 0;
  return next() % bound;
}

std::uint32_t Mutator::interestingLength() {
  static const std::uint32_t kValues[] = {0,     1,     2,     3,      4,      7,      8,
                                          15,    16,    31,    32,     63,     64,     127,
                                          128,   255,   256,   511,    512,    1023,   1024,
                                          2047,  2048,  4095,  4096,   0x10000};
  return kValues[below(std::size(kValues))];
}

std::uint64_t Mutator::interestingWord() {
  // Addresses and integers that trip alignment, sign, and range checks. The
  // arena constants are real, mapped user-mode addresses: a driver that follows
  // one lands in valid memory and keeps going, which is how a run gets deep.
  static const std::uint64_t kValues[] = {
      0x0000000000000000ull,
      0x0000000000000001ull,
      0x0000000000000002ull,
      0x0000000000000007ull,
      0x0000000000000008ull,
      0x000000000000007Full,
      0x0000000000000080ull,
      0x00000000000000FFull,
      0x0000000000000100ull,
      0x0000000000000FFFull,
      0x0000000000001000ull,
      0x000000000000FFFFull,
      0x0000000000010000ull,
      0x000000007FFFFFFFull,
      0x0000000080000000ull,
      0x00000000FFFFFFFFull,
      0x00007FFFFFFEFFFFull,  // highest canonical user address
      0xFFFF800000000000ull,  // first canonical kernel address
      0xFFFFFFFFFFFFFFFFull,
      0xFFFFFFFFFFFFFFF0ull,
  };
  static const std::uint64_t kArena[] = {
      arena::kUserBase,
      arena::kUserBuffer,
      arena::kUserBuffer + 8,
      arena::kUserBuffer - 8,
      arena::kUserBase + arena::kUserSize - 8,
      arena::kUserBase + arena::kUserSize,
      arena::kUserBuffer + 0x1000,
  };

  // A third of pointer-sized writes are real arena addresses; the rest are
  // boundary values that a range check should have rejected.
  if (below(3) == 0) return kArena[below(std::size(kArena))];
  return kValues[below(std::size(kValues))];
}

void Mutator::chooseIoctl(FuzzInput& input) {
  if (ioctls_.empty() || below(100) < 8) {
    input.ioctl = static_cast<std::uint32_t>(next());
  } else {
    input.ioctl = ioctls_[below(ioctls_.size())];

    // Neighbouring function numbers. A driver's codes usually share one device
    // type and differ only in the function field, and the compiler folds all but
    // the first into `sub edx, 4` -- so the scan finds the base and nothing
    // else. Stepping the function field reaches the rest of that table, which on
    // a real driver means codes no immediate ever names.
    const std::uint32_t step = 1 + static_cast<std::uint32_t>(below(4));
    switch (below(4)) {
      case 0:
        input.ioctl += step * 4;  // next function numbers
        break;
      case 1:
        input.ioctl -= step * 4;
        break;
      case 2: {
        // Any function number at all, device and access bits preserved.
        const std::uint32_t function = static_cast<std::uint32_t>(below(0x1000));
        input.ioctl = (input.ioctl & 0xFFFF0003u) | (function << 2);
        break;
      }
      default:
        break;  // keep the harvested code exactly as it is
    }
  }
  // Keep the low two access bits and the method bits inside their legal range
  // often enough that the encoding helpers stay meaningful, but not always --
  // a driver comparing an unmasked dword is itself worth testing.
  if (below(10) < 8) {
    const std::uint32_t method =
        static_cast<std::uint32_t>(below(4));
    input.ioctl = (input.ioctl & ~0x0000C000u) | (method << 14);
  }
}

void Mutator::applyOne(FuzzInput& input, const std::vector<FuzzInput>& corpus) {
  const std::uint64_t choice = below(100);

  if (choice < 22) {
    chooseIoctl(input);
    return;
  }

  if (choice < 30) {
    input.output_length = interestingLength();
    if (input.output_length > kMaxOutputLength) input.output_length = kMaxOutputLength;
    return;
  }

  if (choice < 40) {
    if (input.data.empty()) {
      input.data.assign(1, 0);
    }
    const std::size_t at = static_cast<std::size_t>(below(input.data.size()));
    input.data[at] ^= static_cast<std::uint8_t>(1u << below(8));
    return;
  }

  if (choice < 50) {
    if (input.data.empty()) input.data.assign(8, 0);
    static const std::uint8_t kInteresting[] = {0x00, 0x01, 0x7F, 0x80, 0xFF};
    const std::size_t at = static_cast<std::size_t>(below(input.data.size()));
    input.data[at] = kInteresting[below(std::size(kInteresting))];
    return;
  }

  if (choice < 62) {
    // 32-bit interesting value at an aligned offset.
    if (input.data.size() < 4) input.data.resize(4, 0);
    const std::size_t slots = input.data.size() / 4;
    const std::size_t at = static_cast<std::size_t>(below(slots)) * 4;
    const std::uint32_t value = static_cast<std::uint32_t>(interestingWord());
    std::memcpy(input.data.data() + at, &value, sizeof(value));
    return;
  }

  if (choice < 78) {
    // 64-bit pointer value at an aligned offset -- the highest-yield operator
    // there is for a driver, because it puts an attacker-chosen address into
    // whatever the handler will dereference next.
    if (input.data.size() < 8) input.data.resize(8, 0);
    const std::size_t slots = input.data.size() / 8;
    const std::size_t at = static_cast<std::size_t>(below(slots)) * 8;
    const std::uint64_t value = interestingWord();
    std::memcpy(input.data.data() + at, &value, sizeof(value));
    return;
  }

  if (choice < 84) {
    // Insert a block: grows a length field's worth of payload past what the
    // driver expects.
    const std::size_t count = 1 + static_cast<std::size_t>(below(32));
    if (input.data.size() + count > kMaxInput) return;
    const std::size_t at = static_cast<std::size_t>(below(input.data.size() + 1));
    std::vector<std::uint8_t> tail(input.data.begin() + static_cast<std::ptrdiff_t>(at),
                                   input.data.end());
    input.data.resize(at + count);
    for (std::size_t i = 0; i < count; ++i) {
      input.data[at + i] = static_cast<std::uint8_t>(next());
    }
    input.data.insert(input.data.end(), tail.begin(), tail.end());
    return;
  }

  if (choice < 90) {
    if (input.data.size() < 2) return;
    const std::size_t count = 1 + static_cast<std::size_t>(below(
                                      std::min<std::size_t>(input.data.size(), 32)));
    const std::size_t at = static_cast<std::size_t>(below(input.data.size() - count + 1));
    input.data.erase(input.data.begin() + static_cast<std::ptrdiff_t>(at),
                     input.data.begin() + static_cast<std::ptrdiff_t>(at + count));
    return;
  }

  if (choice < 96) {
    if (corpus.empty()) return;
    const FuzzInput& donor = corpus[static_cast<std::size_t>(below(corpus.size()))];
    if (donor.data.empty()) return;
    const std::size_t count = 1 + static_cast<std::size_t>(below(
                                      std::min<std::size_t>(donor.data.size(), 64)));
    const std::size_t from = static_cast<std::size_t>(below(donor.data.size() - count + 1));
    if (input.data.size() < count) input.data.resize(count, 0);
    const std::size_t to = static_cast<std::size_t>(below(input.data.size() - count + 1));
    std::memcpy(input.data.data() + to, donor.data.data() + from, count);
    // Splicing a payload without its IOCTL usually reaches nothing, so carry
    // the code across half the time.
    if (below(2) == 0) input.ioctl = donor.ioctl;
    return;
  }

  // Resize to an interesting length, zero-filled. Length-dependent handlers
  // branch on this long before they look at any byte.
  const std::uint32_t target = interestingLength();
  input.data.resize(std::min<std::size_t>(target, kMaxInput), 0);
}

FuzzInput Mutator::mutate(const FuzzInput& base, const std::vector<FuzzInput>& corpus) {
  FuzzInput input = base;

  // Stacked havoc: one operator is often not enough to move off a plateau,
  // but past four the input stops resembling anything the driver parsed.
  const std::uint64_t stacks = 1 + below(4);
  for (std::uint64_t i = 0; i < stacks; ++i) applyOne(input, corpus);

  if (input.data.size() > kMaxInput) input.data.resize(kMaxInput);
  if (input.output_length > kMaxOutputLength) input.output_length = kMaxOutputLength;
  return input;
}
