// ─────────────────────────────────────────────────────────────
// meido — minimal x64 PE image parser
// ─────────────────────────────────────────────────────────────
#pragma once

#include <cstdint>
#include <string>
#include <vector>

struct PeSection {
  std::string name;
  std::uint32_t virtual_address{0};
  std::uint32_t virtual_size{0};
  std::uint32_t raw_pointer{0};
  std::uint32_t raw_size{0};
  std::uint32_t characteristics{0};
};

struct PeImport {
  std::string module;
  std::string name;         // empty when imported by ordinal
  std::uint16_t ordinal{0};
  bool by_ordinal{false};
  std::uint32_t iat_rva{0};  // where the resolved address lives in the image
};

struct PeExport {
  std::string name;
  std::uint32_t rva{0};
};

struct PeRelocation {
  std::uint32_t rva{0};
  std::uint16_t type{0};
};

struct PeImage {
  std::vector<std::uint8_t> file;

  std::uint16_t machine{0};
  std::uint16_t characteristics{0};
  std::uint16_t optional_magic{0};
  std::uint32_t timestamp{0};
  std::uint32_t subsystem{0};

  std::uint64_t image_base{0};
  std::uint32_t size_of_image{0};
  std::uint32_t size_of_headers{0};
  std::uint32_t entry_rva{0};
  std::uint32_t dll_characteristics{0};

  std::vector<PeSection> sections;
  std::vector<PeImport> imports;
  std::vector<PeExport> exports;
  std::vector<PeRelocation> relocations;

  bool parse(const std::string& path, std::string& error);
  const PeExport* findExport(const std::string& name) const;
  std::string summary() const;
};
