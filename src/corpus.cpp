#include "corpus.h"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace fs = std::filesystem;

namespace {

// Pulls the value text out of `"key": <value>` without dragging in a JSON
// library for four fields. Returns an empty string when the key is absent.
std::string field(const std::string& text, const std::string& key) {
  const std::string pattern = "\"" + key + "\"";
  std::size_t at = text.find(pattern);
  if (at == std::string::npos) return {};
  at = text.find(':', at + pattern.size());
  if (at == std::string::npos) return {};

  std::size_t start = at + 1;
  while (start < text.size() && (text[start] == ' ' || text[start] == '\t' || text[start] == '\n' ||
                                 text[start] == '\r')) {
    ++start;
  }
  if (start >= text.size()) return {};

  if (text[start] == '"') {
    const std::size_t close = text.find('"', start + 1);
    if (close == std::string::npos) return {};
    return text.substr(start + 1, close - start - 1);
  }

  std::size_t end = start;
  while (end < text.size() && text[end] != ',' && text[end] != '}' && text[end] != '\n') ++end;
  std::string value = text.substr(start, end - start);
  while (!value.empty() && (value.back() == ' ' || value.back() == '\r')) value.pop_back();
  return value;
}

}  // namespace

bool Corpus::contains(const FuzzInput& input) const {
  return fingerprints_.count(input.fingerprint()) != 0;
}

void Corpus::add(const FuzzInput& input, const std::string& origin, std::uint64_t edges) {
  const std::uint64_t fingerprint = input.fingerprint();
  if (!fingerprints_.insert(fingerprint).second) return;
  entries_.push_back(CorpusEntry{input, origin, edges});
}

bool Corpus::save(const std::string& directory, std::string& error) const {
  if (!ensureDirectory(directory, error)) return false;

  // Wipe stale files first: a corpus that only ever grows on disk would keep
  // resurrecting entries from an older build of the driver.
  std::error_code ignored;
  for (const auto& entry : fs::directory_iterator(directory, ignored)) {
    if (entry.is_regular_file() && entry.path().extension() == ".json") {
      fs::remove(entry.path(), ignored);
    }
  }

  for (std::size_t index = 0; index < entries_.size(); ++index) {
    char name[32];
    std::snprintf(name, sizeof(name), "%06zu.json", index);
    const fs::path path = fs::path(directory) / name;
    if (!writeTextFile(path.string(), serializeInput(entries_[index].input), error)) return false;
  }
  return true;
}

bool Corpus::load(const std::string& directory, std::string& error) {
  std::error_code status;
  if (!fs::is_directory(directory, status)) {
    error = "no corpus directory at '" + directory + "'";
    return false;
  }

  std::vector<fs::path> files;
  for (const auto& entry : fs::directory_iterator(directory, status)) {
    if (entry.is_regular_file() && entry.path().extension() == ".json") files.push_back(entry.path());
  }
  std::sort(files.begin(), files.end());

  for (const fs::path& path : files) {
    std::string text;
    if (!readTextFile(path.string(), text, error)) return false;
    FuzzInput input;
    if (!deserializeInput(text, input)) {
      error = "malformed corpus entry '" + path.string() + "'";
      return false;
    }
    add(input, "load");
  }
  return true;
}

std::string serializeInput(const FuzzInput& input) {
  char buffer[64];
  std::ostringstream text;
  text << "{\n";
  std::snprintf(buffer, sizeof(buffer), "  0x%08X", input.ioctl);
  text << "  \"ioctl\": \"" << buffer << "\",\n";
  text << "  \"output_length\": " << input.output_length << ",\n";
  text << "  \"input_length\": " << input.data.size() << ",\n";
  text << "  \"input_hex\": \"" << toHex(input.data) << "\"\n";
  text << "}\n";
  return text.str();
}

bool deserializeInput(const std::string& text, FuzzInput& input) {
  const std::string ioctl = field(text, "ioctl");
  if (ioctl.empty()) return false;
  input.ioctl = static_cast<std::uint32_t>(std::strtoul(ioctl.c_str(), nullptr, 0));

  const std::string output = field(text, "output_length");
  input.output_length = output.empty() ? 0u
                                       : static_cast<std::uint32_t>(std::strtoul(output.c_str(), nullptr, 0));

  const std::string hex = field(text, "input_hex");
  if (!fromHex(hex, input.data)) return false;

  const std::string declared = field(text, "input_length");
  if (!declared.empty()) {
    const std::size_t expected = static_cast<std::size_t>(std::strtoull(declared.c_str(), nullptr, 0));
    if (expected != input.data.size()) return false;
  }
  return true;
}

bool writeTextFile(const std::string& path, const std::string& text, std::string& error) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out) {
    error = "cannot write '" + path + "'";
    return false;
  }
  out.write(text.data(), static_cast<std::streamsize>(text.size()));
  if (!out) {
    error = "short write on '" + path + "'";
    return false;
  }
  return true;
}

bool readTextFile(const std::string& path, std::string& text, std::string& error) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    error = "cannot read '" + path + "'";
    return false;
  }
  text.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
  return true;
}

bool ensureDirectory(const std::string& path, std::string& error) {
  std::error_code status;
  if (fs::is_directory(path, status)) return true;
  fs::create_directories(path, status);
  if (status) {
    error = "cannot create '" + path + "': " + status.message();
    return false;
  }
  return true;
}
