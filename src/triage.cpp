#include "triage.h"

#include <algorithm>

bool Triage::holds(const FuzzInput& input, const std::string& signature) {
  if (runs_ >= budget_) return false;
  ++runs_;
  const Harness::Run run = harness_.execute(input);
  return run.crashed() && run.signature() == signature;
}

bool Triage::reproduce(const FuzzInput& input, CrashRecord& record, std::uint64_t budget) {
  runs_ = 0;
  budget_ = budget;

  const Harness::Run first = harness_.execute(input);
  ++runs_;
  if (!first.crashed()) {
    record.outcome = Harness::outcomeName(first.outcome);
    record.detail = first.detail;
    record.reproducible = false;
    return false;
  }

  const std::string signature = first.signature();
  record.input = input;
  record.signature = signature;
  record.outcome = Harness::outcomeName(first.outcome);
  record.detail = first.detail;
  record.status = first.status;
  record.fault_address = first.fault_address;
  record.fault_rva = first.fault_rva;
  record.fault_size = first.fault_size;
  record.fault_access = first.fault_access;
  record.original_length = input.data.size();
  record.minimized_length = input.data.size();

  // Same input, fresh engine, same fault site. Two independent address spaces
  // agreeing means the input is the cause, not leftover state.
  const Harness::Run second = harness_.execute(input);
  ++runs_;
  record.reproducible = second.crashed() && second.signature() == signature;
  return record.reproducible;
}

void Triage::minimize(CrashRecord& record, std::uint64_t budget) {
  runs_ = 0;
  budget_ = budget;
  if (!record.reproducible) return;

  const std::string signature = record.signature;
  FuzzInput candidate = record.input;

  // ── pass 1: truncate ──────────────────────────────────────
  // Halving removes whole structures at once; the final shave at one byte per
  // step removes the trailing filler that a length check happens to require.
  std::size_t length = candidate.data.size();
  for (std::size_t step = length / 2; step >= 1; step /= 2) {
    if (length <= step) continue;
    FuzzInput trial = candidate;
    trial.data.resize(length - step);
    if (holds(trial, signature)) {
      candidate.data.resize(length - step);
      length = candidate.data.size();
    }
    if (step == 1) break;
  }
  while (!candidate.data.empty()) {
    FuzzInput trial = candidate;
    trial.data.pop_back();
    if (!holds(trial, signature)) break;
    candidate.data.pop_back();
  }

  // ── pass 2: zero bytes ────────────────────────────────────
  // Length often matters even when the contents do not, so this pass keeps the
  // size and clears whatever the driver does not actually inspect.
  for (std::size_t index = 0; index < candidate.data.size(); ++index) {
    if (candidate.data[index] == 0) continue;
    FuzzInput trial = candidate;
    trial.data[index] = 0;
    if (holds(trial, signature)) candidate.data[index] = 0;
  }

  // ── pass 3: output length ─────────────────────────────────
  for (std::uint32_t value : {0u, 1u, 4u, 8u, 16u, 64u, 256u, 4096u}) {
    if (value >= candidate.output_length) continue;
    FuzzInput trial = candidate;
    trial.output_length = value;
    if (holds(trial, signature)) candidate.output_length = value;
  }

  record.input = candidate;
  record.minimized_length = candidate.data.size();
  record.minimization_runs = runs_;
}
