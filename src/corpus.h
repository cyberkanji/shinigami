// ─────────────────────────────────────────────────────────────
// shinigami — the corpus
//
// An input is worth keeping when it made the driver take a branch nothing else
// had taken. That is the whole admission rule: `Harness::execute` fills a 64K
// edge bitmap, the fuzzer diffs it against everything seen so far, and an input
// that contributes at least one new edge joins the corpus and becomes a parent
// for the next round.
// ─────────────────────────────────────────────────────────────
#pragma once

#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>

#include "input.h"

struct CorpusEntry {
  FuzzInput input;
  std::string origin;   // "seed", "mutate", "splice"
  std::uint64_t edges{0};  // edges this input was the first to reach
};

class Corpus {
 public:
  bool contains(const FuzzInput& input) const;
  void add(const FuzzInput& input, const std::string& origin, std::uint64_t edges = 0);
  std::size_t size() const { return entries_.size(); }
  const std::vector<CorpusEntry>& entries() const { return entries_; }
  const FuzzInput& at(std::size_t index) const { return entries_[index].input; }

  // One file per input: `corpus/000123.json`. Reloading a corpus lets a later
  // session start where the previous one stopped instead of re-deriving edges.
  bool save(const std::string& directory, std::string& error) const;
  bool load(const std::string& directory, std::string& error);

 private:
  std::vector<CorpusEntry> entries_;
  std::unordered_set<std::uint64_t> fingerprints_;
};

// Minimal JSON writer/reader for the one shape this tool persists. Not a
// general parser: it knows the keys it writes, refuses anything else.
std::string serializeInput(const FuzzInput& input);
bool deserializeInput(const std::string& text, FuzzInput& input);

bool writeTextFile(const std::string& path, const std::string& text, std::string& error);
bool readTextFile(const std::string& path, std::string& text, std::string& error);
bool ensureDirectory(const std::string& path, std::string& error);
