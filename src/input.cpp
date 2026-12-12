#include "input.h"

#include <cstdio>

namespace {

constexpr std::uint64_t kFnvOffset = 0xCBF29CE484222325ull;
constexpr std::uint64_t kFnvPrime = 0x100000001B3ull;

void mix(std::uint64_t& hash, std::uint64_t value) {
  for (int i = 0; i < 8; ++i) {
    hash ^= (value >> (i * 8)) & 0xFF;
    hash *= kFnvPrime;
  }
}

const char* deviceName(std::uint32_t device) {
  switch (device) {
    case 0x0001: return "FILE_DEVICE_BEEP";
    case 0x0002: return "FILE_DEVICE_CD_ROM";
    case 0x0003: return "FILE_DEVICE_CD_ROM_FILE_SYSTEM";
    case 0x0004: return "FILE_DEVICE_CONTROLLER";
    case 0x0005: return "FILE_DEVICE_DATALINK";
    case 0x0006: return "FILE_DEVICE_DFS";
    case 0x0007: return "FILE_DEVICE_DISK";
    case 0x0008: return "FILE_DEVICE_DISK_FILE_SYSTEM";
    case 0x0009: return "FILE_DEVICE_FILE_SYSTEM";
    case 0x000A: return "FILE_DEVICE_INPORT_PORT";
    case 0x000B: return "FILE_DEVICE_KEYBOARD";
    case 0x000C: return "FILE_DEVICE_MAILSLOT";
    case 0x000D: return "FILE_DEVICE_MIDI_IN";
    case 0x000E: return "FILE_DEVICE_MIDI_OUT";
    case 0x000F: return "FILE_DEVICE_MOUSE";
    case 0x0010: return "FILE_DEVICE_MULTI_UNC_PROVIDER";
    case 0x0011: return "FILE_DEVICE_NAMED_PIPE";
    case 0x0012: return "FILE_DEVICE_NETWORK";
    case 0x0013: return "FILE_DEVICE_NETWORK_BROWSER";
    case 0x0014: return "FILE_DEVICE_NETWORK_FILE_SYSTEM";
    case 0x0015: return "FILE_DEVICE_NULL";
    case 0x0016: return "FILE_DEVICE_PARALLEL_PORT";
    case 0x0017: return "FILE_DEVICE_PHYSICAL_NETCARD";
    case 0x0018: return "FILE_DEVICE_PRINTER";
    case 0x0019: return "FILE_DEVICE_SCANNER";
    case 0x001A: return "FILE_DEVICE_SERIAL_MOUSE_PORT";
    case 0x001B: return "FILE_DEVICE_SERIAL_PORT";
    case 0x001C: return "FILE_DEVICE_SCREEN";
    case 0x001D: return "FILE_DEVICE_SOUND";
    case 0x001E: return "FILE_DEVICE_STREAMS";
    case 0x001F: return "FILE_DEVICE_TAPE";
    case 0x0020: return "FILE_DEVICE_TAPE_FILE_SYSTEM";
    case 0x0021: return "FILE_DEVICE_TRANSPORT";
    case 0x0022: return "FILE_DEVICE_UNKNOWN";
    case 0x0023: return "FILE_DEVICE_VIDEO";
    case 0x0024: return "FILE_DEVICE_VIRTUAL_DISK";
    case 0x0025: return "FILE_DEVICE_WAVE_IN";
    case 0x0026: return "FILE_DEVICE_WAVE_OUT";
    case 0x0027: return "FILE_DEVICE_8042_PORT";
    case 0x0028: return "FILE_DEVICE_NETWORK_REDIRECTOR";
    case 0x0029: return "FILE_DEVICE_BATTERY";
    case 0x002A: return "FILE_DEVICE_BUS_EXTENDER";
    case 0x002B: return "FILE_DEVICE_MODEM";
    case 0x002C: return "FILE_DEVICE_VDM";
    case 0x002D: return "FILE_DEVICE_MASS_STORAGE";
    case 0x002E: return "FILE_DEVICE_SMB";
    case 0x002F: return "FILE_DEVICE_KS";
    case 0x0030: return "FILE_DEVICE_CHANGER";
    case 0x0031: return "FILE_DEVICE_SMARTCARD";
    case 0x0032: return "FILE_DEVICE_ACPI";
    case 0x0033: return "FILE_DEVICE_DVD";
    case 0x0034: return "FILE_DEVICE_FULLSCREEN_VIDEO";
    case 0x0035: return "FILE_DEVICE_DFS_FILE_SYSTEM";
    case 0x0036: return "FILE_DEVICE_DFS_VOLUME";
    case 0x0037: return "FILE_DEVICE_SERENUM";
    case 0x0038: return "FILE_DEVICE_TERMSRV";
    case 0x0039: return "FILE_DEVICE_KSEC";
    case 0x003A: return "FILE_DEVICE_FIPS";
    case 0x003B: return "FILE_DEVICE_INFINIBAND";
    case 0x003E: return "FILE_DEVICE_VMBUS";
    case 0x003F: return "FILE_DEVICE_CRYPT_PROVIDER";
    case 0x0040: return "FILE_DEVICE_WPD";
    case 0x0041: return "FILE_DEVICE_BLUETOOTH";
    case 0x0042: return "FILE_DEVICE_MT_COMPOSITE";
    case 0x0043: return "FILE_DEVICE_MT_TRANSPORT";
    case 0x0044: return "FILE_DEVICE_BIOMETRIC";
    case 0x0045: return "FILE_DEVICE_PMI";
    case 0x0046: return "FILE_DEVICE_EHSTOR";
    case 0x0047: return "FILE_DEVICE_DEVAPI";
    case 0x0048: return "FILE_DEVICE_GPIO";
    case 0x0049: return "FILE_DEVICE_USBEX";
    default: return nullptr;
  }
}

}  // namespace

std::uint64_t FuzzInput::fingerprint() const {
  std::uint64_t hash = kFnvOffset;
  mix(hash, ioctl);
  mix(hash, output_length);
  mix(hash, data.size());
  for (std::uint8_t byte : data) {
    hash ^= byte;
    hash *= kFnvPrime;
  }
  return hash;
}

std::string toHex(const std::vector<std::uint8_t>& bytes) {
  static const char kDigits[] = "0123456789ABCDEF";
  std::string text;
  text.reserve(bytes.size() * 2);
  for (std::uint8_t byte : bytes) {
    text.push_back(kDigits[byte >> 4]);
    text.push_back(kDigits[byte & 0xF]);
  }
  return text;
}

bool fromHex(const std::string& text, std::vector<std::uint8_t>& out) {
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };

  std::string cleaned;
  cleaned.reserve(text.size());
  for (char c : text) {
    if (c == ' ' || c == '-' || c == '_' || c == ':' || c == '\t' || c == '\n' || c == '\r') continue;
    cleaned.push_back(c);
  }
  if (cleaned.size() % 2 != 0) return false;

  out.clear();
  out.reserve(cleaned.size() / 2);
  for (std::size_t i = 0; i < cleaned.size(); i += 2) {
    const int hi = nibble(cleaned[i]);
    const int lo = nibble(cleaned[i + 1]);
    if (hi < 0 || lo < 0) return false;
    out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
  }
  return true;
}

std::string describeIoctl(std::uint32_t code) {
  char prefix[16];
  std::snprintf(prefix, sizeof(prefix), "0x%08X", code);

  const std::uint32_t method = ioctlMethod(code);
  const char* method_name = method == kMethodBuffered  ? "METHOD_BUFFERED"
                            : method == kMethodInDirect ? "METHOD_IN_DIRECT"
                            : method == kMethodOutDirect ? "METHOD_OUT_DIRECT"
                                                         : "METHOD_NEITHER";
  const char* access_name = ioctlAccess(code) == 0 ? "FILE_ANY_ACCESS"
                            : ioctlAccess(code) == 1 ? "FILE_READ_ACCESS"
                            : ioctlAccess(code) == 2 ? "FILE_WRITE_ACCESS"
                                                     : "FILE_READ|WRITE_ACCESS";

  const char* device = deviceName(ioctlDevice(code));
  char device_fallback[16];
  if (device == nullptr) {
    std::snprintf(device_fallback, sizeof(device_fallback), "0x%04X", ioctlDevice(code));
    device = device_fallback;
  }

  char buffer[192];
  std::snprintf(buffer, sizeof(buffer), "%s (%s, %s, %s, function %u)", prefix, device, method_name,
                access_name, ioctlFunction(code));
  return buffer;
}

std::string describeDevice(std::uint32_t device) {
  const char* name = deviceName(device);
  char prefix[16];
  std::snprintf(prefix, sizeof(prefix), "0x%04X", device);
  return name != nullptr ? std::string(name) + " (" + prefix + ")" : std::string(prefix);
}
