// ─────────────────────────────────────────────────────────────
// shinigami — crash reproduction and minimisation
//
// A fault in an emulator is only a finding if it is repeatable and the input
// that caused it is small enough to read. Both are checked here before the
// crash is written to disk, because a report that cannot be replayed is worse
// than no report: it costs a maintainer an afternoon to disprove.
// ─────────────────────────────────────────────────────────────
#pragma once

#include <cstdint>
#include <string>

#include "harness.h"
#include "input.h"

struct CrashRecord {
  FuzzInput input;
  std::string signature;   // "memory-fault@0x1234:2"
  std::string outcome;     // Harness::outcomeName
  std::string detail;

  std::uint32_t status{0};
  std::uint64_t fault_address{0};
  std::uint64_t fault_rva{0};
  std::uint32_t fault_size{0};
  std::uint8_t fault_access{0};

  std::size_t original_length{0};
  std::size_t minimized_length{0};
  std::size_t minimization_runs{0};
  bool reproducible{false};
};

class Triage {
 public:
  explicit Triage(Harness& harness) : harness_(harness) {}

  // Runs the input twice. A fault that does not survive the second run is an
  // emulator artefact or a timing effect, and is dropped.
  bool reproduce(const FuzzInput& input, CrashRecord& record, std::uint64_t budget = 4000);

  // Shrinks the input while the exact fault site holds. Truncation first
  // (cheapest, biggest wins), then byte zeroing, then the output length.
  void minimize(CrashRecord& record, std::uint64_t budget = 4000);

 private:
  bool holds(const FuzzInput& input, const std::string& signature);

  Harness& harness_;
  std::uint64_t runs_{0};
  std::uint64_t budget_{0};
};
