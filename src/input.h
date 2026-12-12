// ─────────────────────────────────────────────────────────────
// shinigami — the fuzz input
//
// One execution's worth of everything a caller can choose. A driver that
// dispatches IRP_MJ_DEVICE_CONTROL can only branch on four things the
// attacker controls: the IOCTL code, the length of the input buffer, the
// length of the output buffer, and the bytes themselves. Those four fields
// are the whole search space, so they are the whole structure.
// ─────────────────────────────────────────────────────────────
#pragma once

#include <cstdint>
#include <string>
#include <vector>

struct FuzzInput {
  std::uint32_t ioctl{0};
  std::uint32_t output_length{0};
  std::vector<std::uint8_t> data;

  // The value every derived decision hangs off: allocator placement, corpus
  // dedup, crash reproducibility. It must depend on nothing but the four
  // fields above, or a saved input stops replaying the same way it first ran.
  std::uint64_t fingerprint() const;
};

std::string toHex(const std::vector<std::uint8_t>& bytes);
bool fromHex(const std::string& text, std::vector<std::uint8_t>& out);

// IOCTL encoding, from winioctl.h. The method decides which buffer pointer the
// driver dereferences, so both the harness and the mutator have to agree on it.
constexpr std::uint32_t kMethodBuffered = 0;
constexpr std::uint32_t kMethodInDirect = 1;
constexpr std::uint32_t kMethodOutDirect = 2;
constexpr std::uint32_t kMethodNeither = 3;

constexpr std::uint32_t ioctlMethod(std::uint32_t code) { return (code >> 14) & 0x3; }
constexpr std::uint32_t ioctlFunction(std::uint32_t code) { return (code >> 2) & 0xFFF; }
constexpr std::uint32_t ioctlDevice(std::uint32_t code) { return (code >> 16) & 0xFFFF; }
constexpr std::uint32_t ioctlAccess(std::uint32_t code) { return code & 0x3; }

// 0x0022200B -> "0x0022200B (FILE_DEVICE_UNKNOWN, METHOD_BUFFERED, FILE_ANY_ACCESS)"
std::string describeIoctl(std::uint32_t code);

// 0x0002 -> "FILE_DEVICE_CD_ROM (0x0002)", for the devices a driver registered.
std::string describeDevice(std::uint32_t device);
