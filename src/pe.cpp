#include "pe.h"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <sstream>

namespace {

std::uint16_t readU16(const std::vector<std::uint8_t>& data, std::size_t offset) {
  return static_cast<std::uint16_t>(data[offset] | (data[offset + 1] << 8));
}

std::uint32_t readU32(const std::vector<std::uint8_t>& data, std::size_t offset) {
  return static_cast<std::uint32_t>(data[offset]) |
         (static_cast<std::uint32_t>(data[offset + 1]) << 8) |
         (static_cast<std::uint32_t>(data[offset + 2]) << 16) |
         (static_cast<std::uint32_t>(data[offset + 3]) << 24);
}

std::uint64_t readU64(const std::vector<std::uint8_t>& data, std::size_t offset) {
  return static_cast<std::uint64_t>(readU32(data, offset)) |
         (static_cast<std::uint64_t>(readU32(data, offset + 4)) << 32);
}

bool inRange(const std::vector<std::uint8_t>& data, std::size_t offset, std::size_t count) {
  return offset <= data.size() && count <= data.size() - offset;
}

std::string readString(const std::vector<std::uint8_t>& data, std::size_t offset,
                       std::size_t limit = 256) {
  std::string text;
  while (offset < data.size() && text.size() < limit) {
    const char c = static_cast<char>(data[offset++]);
    if (c == '\0') break;
    text.push_back(c);
  }
  return text;
}

std::string sectionName(const std::vector<std::uint8_t>& data, std::size_t offset) {
  char name[9] = {0};
  for (int i = 0; i < 8 && offset + i < data.size(); ++i) name[i] = static_cast<char>(data[offset + i]);
  return name;
}

struct RvaMapper {
  const PeImage& image;

  std::size_t toOffset(std::uint32_t rva) const {
    for (const PeSection& section : image.sections) {
      const std::uint32_t span = std::max(section.virtual_size, section.raw_size);
      if (rva >= section.virtual_address && rva < section.virtual_address + span) {
        const std::uint32_t delta = rva - section.virtual_address;
        if (delta >= section.raw_size) return 0;  // zero-filled tail
        return static_cast<std::size_t>(section.raw_pointer) + delta;
      }
    }
    if (rva < image.size_of_headers) return rva;
    return 0;
  }
};

}  // namespace

bool PeImage::parse(const std::string& path, std::string& error) {
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    error = "cannot open '" + path + "'";
    return false;
  }

  file.assign(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
  if (file.size() < 0x40) {
    error = "file is too small to be a PE";
    return false;
  }
  if (file[0] != 'M' || file[1] != 'Z') {
    error = "missing MZ header";
    return false;
  }

  const std::size_t pe_offset = readU32(file, 0x3C);
  if (!inRange(file, pe_offset, 24) || file[pe_offset] != 'P' || file[pe_offset + 1] != 'E' ||
      file[pe_offset + 2] != 0 || file[pe_offset + 3] != 0) {
    error = "missing PE signature";
    return false;
  }

  const std::size_t coff = pe_offset + 4;
  machine = readU16(file, coff);
  const std::uint16_t section_count = readU16(file, coff + 2);
  timestamp = readU32(file, coff + 4);
  const std::uint16_t optional_size = readU16(file, coff + 16);
  characteristics = readU16(file, coff + 18);

  if (machine != 0x8664) {
    error = "not an x64 image (machine 0x" + std::to_string(machine) + ")";
    return false;
  }

  const std::size_t optional = coff + 20;
  if (!inRange(file, optional, optional_size) || optional_size < 112) {
    error = "truncated optional header";
    return false;
  }

  optional_magic = readU16(file, optional);
  if (optional_magic != 0x20B) {
    error = "not PE32+ (magic 0x" + std::to_string(optional_magic) + ")";
    return false;
  }

  entry_rva = readU32(file, optional + 16);
  image_base = readU64(file, optional + 24);
  size_of_image = readU32(file, optional + 56);
  size_of_headers = readU32(file, optional + 60);
  subsystem = readU16(file, optional + 68);
  dll_characteristics = readU16(file, optional + 70);
  const std::uint32_t directory_count = readU32(file, optional + 108);

  const std::size_t section_table = optional + optional_size;
  if (!inRange(file, section_table, static_cast<std::size_t>(section_count) * 40)) {
    error = "section table runs past the end of the file";
    return false;
  }

  sections.clear();
  for (std::uint16_t i = 0; i < section_count; ++i) {
    const std::size_t base = section_table + static_cast<std::size_t>(i) * 40;
    PeSection section;
    section.name = sectionName(file, base);
    section.virtual_size = readU32(file, base + 8);
    section.virtual_address = readU32(file, base + 12);
    section.raw_size = readU32(file, base + 16);
    section.raw_pointer = readU32(file, base + 20);
    section.characteristics = readU32(file, base + 36);
    sections.push_back(std::move(section));
  }

  auto directory = [&](std::uint32_t index, std::uint32_t& rva, std::uint32_t& size) {
    if (index >= directory_count) {
      rva = 0;
      size = 0;
      return;
    }
    const std::size_t entry = optional + 112 + static_cast<std::size_t>(index) * 8;
    if (!inRange(file, entry, 8)) {
      rva = 0;
      size = 0;
      return;
    }
    rva = readU32(file, entry);
    size = readU32(file, entry + 4);
  };

  RvaMapper mapper{*this};

  // ── imports ────────────────────────────────────────────────
  imports.clear();
  std::uint32_t import_rva = 0;
  std::uint32_t import_size = 0;
  directory(1, import_rva, import_size);
  if (import_rva != 0) {
    std::size_t descriptor = mapper.toOffset(import_rva);
    for (std::size_t guard = 0; descriptor != 0 && guard < 512; ++guard) {
      const std::size_t offset = descriptor;
      descriptor = 0;
      if (!inRange(file, offset, 20)) break;

      const std::uint32_t original_thunk = readU32(file, offset);
      const std::uint32_t name_rva = readU32(file, offset + 12);
      const std::uint32_t first_thunk = readU32(file, offset + 16);
      if (original_thunk == 0 && name_rva == 0 && first_thunk == 0) break;

      const std::string module = readString(file, mapper.toOffset(name_rva));
      const std::uint32_t thunk_rva = original_thunk ? original_thunk : first_thunk;

      for (std::uint32_t index = 0; index < 4096; ++index) {
        const std::size_t thunk_offset = mapper.toOffset(thunk_rva + index * 8);
        if (thunk_offset == 0 || !inRange(file, thunk_offset, 8)) break;
        const std::uint64_t value = readU64(file, thunk_offset);
        if (value == 0) break;

        PeImport entry;
        entry.module = module;
        entry.iat_rva = first_thunk + index * 8;
        if (value & 0x8000000000000000ull) {
          entry.by_ordinal = true;
          entry.ordinal = static_cast<std::uint16_t>(value & 0xFFFF);
        } else {
          const std::size_t name_offset = mapper.toOffset(static_cast<std::uint32_t>(value & 0x7FFFFFFF));
          entry.name = readString(file, name_offset + 2);
        }
        imports.push_back(std::move(entry));
      }

      descriptor = offset + 20;
    }
  }

  // ── exports ────────────────────────────────────────────────
  exports.clear();
  std::uint32_t export_rva = 0;
  std::uint32_t export_size = 0;
  directory(0, export_rva, export_size);
  if (export_rva != 0) {
    const std::size_t base = mapper.toOffset(export_rva);
    if (base != 0 && inRange(file, base, 40)) {
      const std::uint32_t function_count = readU32(file, base + 20);
      const std::uint32_t name_count = readU32(file, base + 24);
      const std::uint32_t functions = readU32(file, base + 28);
      const std::uint32_t names = readU32(file, base + 32);
      const std::uint32_t ordinals = readU32(file, base + 36);

      for (std::uint32_t i = 0; i < name_count && i < 4096; ++i) {
        const std::size_t name_entry = mapper.toOffset(names + i * 4);
        const std::size_t ordinal_entry = mapper.toOffset(ordinals + i * 2);
        if (name_entry == 0 || ordinal_entry == 0) break;
        const std::uint32_t name_offset = readU32(file, name_entry);
        const std::uint16_t index = readU16(file, ordinal_entry);
        if (index >= function_count) continue;
        const std::size_t function_entry = mapper.toOffset(functions + index * 4);
        if (function_entry == 0) continue;
        PeExport symbol;
        symbol.name = readString(file, mapper.toOffset(name_offset));
        symbol.rva = readU32(file, function_entry);
        exports.push_back(std::move(symbol));
      }
    }
  }

  // ── relocations ────────────────────────────────────────────
  relocations.clear();
  std::uint32_t reloc_rva = 0;
  std::uint32_t reloc_size = 0;
  directory(5, reloc_rva, reloc_size);
  if (reloc_rva != 0) {
    std::uint32_t cursor = 0;
    while (cursor + 8 <= reloc_size) {
      const std::size_t block = mapper.toOffset(reloc_rva + cursor);
      if (block == 0 || !inRange(file, block, 8)) break;
      const std::uint32_t page = readU32(file, block);
      const std::uint32_t block_size = readU32(file, block + 4);
      if (block_size < 8 || cursor + block_size > reloc_size) break;

      const std::uint32_t entries = (block_size - 8) / 2;
      for (std::uint32_t i = 0; i < entries; ++i) {
        const std::size_t entry_offset = block + 8 + i * 2;
        if (!inRange(file, entry_offset, 2)) break;
        const std::uint16_t entry = readU16(file, entry_offset);
        PeRelocation relocation;
        relocation.type = static_cast<std::uint16_t>(entry >> 12);
        relocation.rva = page + (entry & 0x0FFF);
        if (relocation.type == 0) continue;  // absolute, padding
        relocations.push_back(relocation);
      }
      cursor += block_size;
    }
  }

  return true;
}

const PeExport* PeImage::findExport(const std::string& name) const {
  for (const PeExport& symbol : exports) {
    if (symbol.name == name) return &symbol;
  }
  return nullptr;
}

std::string PeImage::summary() const {
  std::ostringstream text;
  text << "image     base=0x" << std::hex << image_base << " size=0x" << size_of_image
       << " entry=0x" << entry_rva << std::dec << "\n";
  text << "sections  " << sections.size() << "  imports " << imports.size() << "  exports "
       << exports.size() << "  relocs " << relocations.size() << "\n";
  return text.str();
}
