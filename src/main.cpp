// ─────────────────────────────────────────────────────────────
// shinigami — coverage-guided IOCTL fuzzer for Windows kernel drivers
//
//   shinigami --driver C:\Windows\System32\drivers\beep.sys
//   shinigami --driver driver.sys --iterations 50000 --out out
//   shinigami --driver driver.sys --harvest-only
//   shinigami --scan C:\Windows\System32\drivers
//
// The driver is mapped into an emulated x86-64 kernel address space, its
// imports are replaced with stubs that answer like the real thing, DriverEntry
// runs against a synthetic DRIVER_OBJECT, and then the IRP_MJ_DEVICE_CONTROL
// handler is called over and over with mutated requests while an edge bitmap
// decides which inputs were interesting enough to keep.
// ─────────────────────────────────────────────────────────────
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "corpus.h"
#include "fuzz.h"
#include "harness.h"
#include "input.h"
#include "pe.h"
#include "triage.h"
#include "ui.h"

namespace fs = std::filesystem;

namespace {

struct Options {
  std::string driver;
  std::string scan_directory;
  std::string out{"shinigami-out"};
  std::string replay;
  std::vector<std::uint32_t> ioctls;

  std::uint64_t iterations{20000};
  std::uint64_t seed{1};
  std::uint64_t timeout_ms{100};
  std::uint64_t max_instructions{300'000};
  std::uint64_t budget_ms{0};

  bool kernel_requestor{false};
  bool list_ioctls{false};
  bool harvest_only{false};
  bool quiet{false};
  bool verbose{false};
  bool no_tui{false};
  bool ui_preview{false};
  bool minimize{true};
  bool help{false};
};

// What the caller sees when the campaign finishes. The dashboard reads from
// the same counters, so the summary and the screen can never disagree.
struct Campaign {
  bool dispatched{false};
  std::size_t ioctls{0};
  std::size_t codes{0};
  std::size_t seeds{0};
  std::size_t executions{0};
  std::size_t edges{0};
  std::size_t corpus{0};
  std::size_t stalls{0};
  // Executions the host had to abandon because the exception fired in this
  // process rather than in the guest. Counted, never hidden: a run that did not
  // produce an answer is not a run that passed.
  std::size_t host_faults{0};
  std::vector<CrashRecord> crashes;
};

const char* statusName(std::uint32_t status) {
  switch (status) {
    case 0x00000000: return "STATUS_SUCCESS";
    case 0x00000103: return "STATUS_PENDING";
    case 0x80000005: return "STATUS_BUFFER_OVERFLOW";
    case 0xC0000001: return "STATUS_UNSUCCESSFUL";
    case 0xC0000002: return "STATUS_NOT_IMPLEMENTED";
    case 0xC000000D: return "STATUS_INVALID_PARAMETER";
    case 0xC0000010: return "STATUS_INVALID_DEVICE_REQUEST";
    case 0xC0000017: return "STATUS_NO_MEMORY";
    case 0xC0000022: return "STATUS_ACCESS_DENIED";
    case 0xC0000023: return "STATUS_BUFFER_TOO_SMALL";
    case 0xC0000034: return "STATUS_OBJECT_NAME_NOT_FOUND";
    case 0xC000009A: return "STATUS_INSUFFICIENT_RESOURCES";
    case 0xC00000BB: return "STATUS_NOT_SUPPORTED";
    case 0xC0000103: return "STATUS_INVALID_DEVICE_STATE";
    case 0xC0000206: return "STATUS_INVALID_BUFFER_SIZE";
    default: return nullptr;
  }
}

std::string statusText(std::uint32_t status) {
  char buffer[32];
  std::snprintf(buffer, sizeof(buffer), "0x%08X", status);
  const char* name = statusName(status);
  // statusName returns nullptr for the several thousand codes not in the table;
  // dereferencing it unconditionally is what turns an unknown status into an
  // access violation in the reporter rather than a line in the report.
  return name != nullptr ? std::string(name) + " (" + buffer + ")" : std::string(buffer);
}

std::string accessText(std::uint8_t access) {
  switch (access) {
    case 1: return "read";
    case 2: return "write";
    case 3: return "execute";
    default: return "access";
  }
}

std::string hex(std::uint64_t value) {
  char buffer[32];
  std::snprintf(buffer, sizeof(buffer), "0x%llX", static_cast<unsigned long long>(value));
  return buffer;
}

// JSON string body. The only field that can carry a backslash is the driver
// path, and an unescaped `C:\Windows\...` makes the report unreadable to every
// JSON parser there is -- which is how the first scan report ended up invalid.
std::string jsonString(const std::string& text) {
  std::string out;
  out.reserve(text.size() + 8);
  for (const char c : text) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (static_cast<unsigned char>(c) < 0x20) {
          char escape[8];
          std::snprintf(escape, sizeof(escape), "\\u%04X", static_cast<unsigned>(c));
          out += escape;
        } else {
          out.push_back(c);
        }
    }
  }
  return out;
}

// The fault column of the crash feed. A wild jump has no width to report — the
// interesting fact is the address it tried to execute — so it says that instead
// of printing "execute 0b @ 0x4141".
std::string faultText(const CrashRecord& crash) {
  if (crash.fault_access == 3) return "jump -> " + hex(crash.fault_address);
  return accessText(crash.fault_access) + " " + std::to_string(crash.fault_size) + "b @ " +
         hex(crash.fault_address);
}

// Device types in the order the driver created them, deduplicated. A driver// that creates three devices of one type should not print that type three times.
std::vector<std::uint32_t> uniqueDevices(const std::vector<std::uint32_t>& devices) {
  std::vector<std::uint32_t> out;
  for (std::uint32_t device : devices) {
    if (std::find(out.begin(), out.end(), device) == out.end()) out.push_back(device);
  }
  return out;
}

// Codes the dispatcher treats differently from a code it does not recognise.
//
// Static harvesting is a pattern scan, so on a large driver most of what it
// returns is an immediate that merely looks like an IOCTL. This pass decides it
// by execution: one control request per device type, carrying a function number
// no driver answers, establishes the status and the control-flow footprint of a
// code the driver does NOT know. A candidate then survives only if it returns a
// different status or reaches an edge the control never reached. The second
// test earns its keep on drivers that answer STATUS_INVALID_PARAMETER to every
// empty request -- status alone would call those indistinguishable.
struct Distinction {
  std::vector<std::uint32_t> codes;
  std::uint32_t control_status{0};
  std::uint32_t control_device{0};
  std::size_t executions{0};
};

template <typename Progress>
Distinction distinguishIoctls(Harness& harness, const std::vector<std::uint32_t>& candidates,
                              bool verbose, Progress&& progress) {
  struct Control {
    std::uint32_t status{0};
    std::vector<std::uint8_t> coverage;
  };
  std::map<std::uint32_t, Control> controls;

  auto controlFor = [&](std::uint32_t device) -> const Control& {
    const auto cached = controls.find(device);
    if (cached != controls.end()) return cached->second;
    FuzzInput unknown;
    unknown.ioctl = (device << 16) | 0x0FFC;  // function 1023: outside any real table
    const Harness::Run run = harness.execute(unknown);
    Control control;
    control.status = run.status;
    control.coverage.assign(harness.bitmap(), harness.bitmap() + Harness::kBitmapSize);
    if (verbose) {
      std::printf("  control     %s -> %s\n", describeDevice(device).c_str(),
                  statusText(control.status).c_str());
    }
    return controls.emplace(device, std::move(control)).first->second;
  };
  auto reachesNewEdge = [](const std::uint8_t* bitmap, const std::vector<std::uint8_t>& control) {
    for (std::size_t index = 0; index < Harness::kBitmapSize; ++index) {
      if (bitmap[index] != 0 && control[index] == 0) return true;
    }
    return false;
  };

  Distinction result;
  for (std::uint32_t code : candidates) {
    // Fetched first: the control run clears the bitmap, so a snapshot taken
    // after the candidate executes would compare the candidate with itself.
    const Control& control = controlFor(ioctlDevice(code));

    FuzzInput candidate;
    candidate.ioctl = code;
    const Harness::Run run = harness.execute(candidate);
    ++result.executions;

    const bool parsed = run.outcome == Harness::Outcome::Returned ||
                        run.outcome == Harness::Outcome::ProbeViolation;
    const bool distinguished =
        parsed && run.status != 0xC0000010u &&
        (run.status != control.status || reachesNewEdge(harness.bitmap(), control.coverage));
    if (verbose) {
      std::printf("  %-10s  %s  %s\n", distinguished ? "seed" : "drop", hex(code).c_str(),
                  statusText(run.status).c_str());
    }
    progress(result.executions, candidates.size(), code, distinguished, run.status);
    if (distinguished) result.codes.push_back(code);
  }

  if (!controls.empty()) {
    result.control_device = controls.begin()->first;
    result.control_status = controls.begin()->second.status;
  }
  return result;
}

std::uint64_t nowMs() {
  using namespace std::chrono;
  return static_cast<std::uint64_t>(
      duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

// Smoothed executions per second. The instantaneous figure jumps by hundreds
// between frames when the corpus is rebuilt, so it is mixed rather than shown.
struct RateMeter {
  std::uint64_t last_ms{0};
  std::uint64_t last_count{0};
  double rate{0};

  void sample(std::uint64_t count, std::uint64_t now) {
    if (last_ms == 0) {
      last_ms = now;
      last_count = count;
      return;
    }
    const double seconds = static_cast<double>(now - last_ms) / 1000.0;
    if (seconds < 0.25) return;
    const double instant = static_cast<double>(count - last_count) / seconds;
    rate = rate == 0.0 ? instant : rate * 0.7 + instant * 0.3;
    last_ms = now;
    last_count = count;
  }
};

void usage() {
  std::printf(
      "\n"
      "usage: shinigami --driver <driver.sys> [options]\n"
      "       shinigami --scan <directory>   [options]\n"
      "\n"
      "target:\n"
      "  --driver <path>        PE image to fuzz (x64 kernel driver)\n"
      "  --scan <directory>     every .sys in the folder, one probe each\n"
      "  --ioctls <list>        comma-separated IOCTL codes; skips the harvest\n"
      "\n"
      "campaign:\n"
      "  --iterations <n>       executions per driver (default 20000)\n"
      "  --seed <n>             mutation seed; the same seed replays the campaign\n"
      "  --replay <file>        re-run one saved input --iterations times and stop\n"
      "  --out <dir>            corpus and crash output (default shinigami-out)\n"
      "  --budget <ms>          wall-clock ceiling, 0 = none\n"
      "  --kernel-requestor     RequestorMode = KernelMode instead of UserMode\n"
      "  --no-minimize          keep crash inputs at full size\n"
      "\n"
      "emulation:\n"
      "  --timeout <ms>         wall clock per execution (default 100)\n"
      "  --max-instructions <n> instruction ceiling per execution\n"
      "\n"
      "output:\n"
      "  --list-ioctls          print the harvested codes before fuzzing\n"
      "  --harvest-only         print the harvested codes and exit\n"
      "  --no-tui               plain lines instead of the live dashboard\n"
      "  --ui-preview           draw one dashboard frame and exit\n"
      "  --verbose              per-execution detail for interesting runs\n"
      "  --quiet                only the crash lines and the summary\n"
      "  --help                 this text\n");
}

bool parseOptions(int argc, char** argv, Options& options) {
  auto parseList = [](const std::string& text, std::vector<std::uint32_t>& out) {
    std::string item;
    std::istringstream stream(text);
    while (std::getline(stream, item, ',')) {
      if (item.empty()) continue;
      out.push_back(static_cast<std::uint32_t>(std::strtoul(item.c_str(), nullptr, 0)));
    }
  };

  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    auto value = [&](std::string& out) -> bool {
      if (i + 1 >= argc) return false;
      out = argv[++i];
      return true;
    };
    auto number = [&](std::uint64_t& out) -> bool {
      std::string text;
      if (!value(text)) return false;
      out = std::strtoull(text.c_str(), nullptr, 0);
      return true;
    };

    if (arg == "--driver") {
      if (!value(options.driver)) return false;
    } else if (arg == "--scan") {
      if (!value(options.scan_directory)) return false;
    } else if (arg == "--out") {
      if (!value(options.out)) return false;
    } else if (arg == "--ioctls") {
      std::string text;
      if (!value(text)) return false;
      parseList(text, options.ioctls);
    } else if (arg == "--replay") {
      if (!value(options.replay)) return false;
    } else if (arg == "--iterations") {
      if (!number(options.iterations)) return false;
    } else if (arg == "--seed") {
      if (!number(options.seed)) return false;
    } else if (arg == "--timeout") {
      if (!number(options.timeout_ms)) return false;
    } else if (arg == "--max-instructions") {
      if (!number(options.max_instructions)) return false;
    } else if (arg == "--budget") {
      if (!number(options.budget_ms)) return false;
    } else if (arg == "--kernel-requestor") {
      options.kernel_requestor = true;
    } else if (arg == "--list-ioctls") {
      options.list_ioctls = true;
    } else if (arg == "--harvest-only") {
      options.harvest_only = true;
    } else if (arg == "--no-minimize") {
      options.minimize = false;
    } else if (arg == "--no-tui") {
      options.no_tui = true;
    } else if (arg == "--ui-preview") {
      options.ui_preview = true;
    } else if (arg == "--quiet") {
      options.quiet = true;
    } else if (arg == "--verbose") {
      options.verbose = true;
    } else if (arg == "--help" || arg == "-h") {
      options.help = true;
    } else {
      std::fprintf(stderr, "shinigami: unknown argument '%s'\n", arg.c_str());
      return false;
    }
  }
  return true;
}

// Folds one execution's edge bitmap into the global set and reports how many
// edges were new. The scan is 64 KB of word compares per run, which is noise
// next to the cost of opening an engine.
std::size_t foldCoverage(const std::uint8_t* local, std::vector<std::uint8_t>& global) {
  std::size_t fresh = 0;
  for (std::size_t index = 0; index < Harness::kBitmapSize; index += 8) {
    std::uint64_t word = 0;
    std::memcpy(&word, local + index, sizeof(word));
    if (word == 0) continue;
    for (std::size_t offset = 0; offset < 8; ++offset) {
      const std::size_t at = index + offset;
      if (local[at] != 0 && global[at] == 0) {
        global[at] = 1;
        ++fresh;
      }
    }
  }
  return fresh;
}

std::size_t countCoverage(const std::vector<std::uint8_t>& global) {
  return static_cast<std::size_t>(std::count(global.begin(), global.end(), std::uint8_t{1}));
}

void writeCrash(const std::string& directory, std::size_t index, const CrashRecord& record,
                std::string& error) {
  char name[64];
  std::snprintf(name, sizeof(name), "crash-%04zu.json", index);
  const fs::path path = fs::path(directory) / name;

  std::ostringstream text;
  text << "{\n";
  text << "  \"signature\": \"" << record.signature << "\",\n";
  text << "  \"outcome\": \"" << record.outcome << "\",\n";
  text << "  \"detail\": \"" << record.detail << "\",\n";
  text << "  \"reproducible\": " << (record.reproducible ? "true" : "false") << ",\n";
  text << "  \"fault\": {\n";
  text << "    \"rva\": \"" << hex(record.fault_rva) << "\",\n";
  text << "    \"address\": \"" << hex(record.fault_address) << "\",\n";
  text << "    \"access\": \"" << accessText(record.fault_access) << "\",\n";
  text << "    \"size\": " << record.fault_size << "\n";
  text << "  },\n";
  text << "  \"status\": \"" << statusText(record.status) << "\",\n";
  text << "  \"input\": {\n";
  text << "    \"ioctl\": \"" << hex(record.input.ioctl) << "\",\n";
  text << "    \"ioctl_decoded\": \"" << describeIoctl(record.input.ioctl) << "\",\n";
  text << "    \"output_length\": " << record.input.output_length << ",\n";
  text << "    \"input_length\": " << record.input.data.size() << ",\n";
  text << "    \"input_hex\": \"" << toHex(record.input.data) << "\"\n";
  text << "  },\n";
  text << "  \"minimization\": {\n";
  text << "    \"original_length\": " << record.original_length << ",\n";
  text << "    \"minimized_length\": " << record.minimized_length << ",\n";
  text << "    \"runs\": " << record.minimization_runs << "\n";
  text << "  }\n";
  text << "}\n";

  writeTextFile(path.string(), text.str(), error);
}

// A replay file is the same three fields the harness needs and nothing else:
// the IOCTL code, the output length the caller asked for, then the input
// bytes. Fixed-width little-endian header so a file written on one machine
// reads back on another.
bool writeReplayFile(const std::string& path, const FuzzInput& input, std::string& error) {
  std::ofstream file(path, std::ios::binary | std::ios::trunc);
  if (!file) {
    error = "cannot write " + path;
    return false;
  }
  file.write(reinterpret_cast<const char*>(&input.ioctl), sizeof(input.ioctl));
  file.write(reinterpret_cast<const char*>(&input.output_length), sizeof(input.output_length));
  if (!input.data.empty()) {
    file.write(reinterpret_cast<const char*>(input.data.data()),
               static_cast<std::streamsize>(input.data.size()));
  }
  file.close();
  return static_cast<bool>(file);
}

bool readReplayFile(const std::string& path, FuzzInput& input, std::string& error) {
  std::ifstream file(path, std::ios::binary);
  if (!file) {
    error = "cannot open " + path;
    return false;
  }
  file.read(reinterpret_cast<char*>(&input.ioctl), sizeof(input.ioctl));
  file.read(reinterpret_cast<char*>(&input.output_length), sizeof(input.output_length));
  if (!file) {
    error = path + " is shorter than the 8-byte header";
    return false;
  }
  // A replay file is untrusted like anything else off disk: cap the read so a
  // corrupt length cannot make the loader allocate gigabytes.
  constexpr std::size_t kMaxReplay = 1u << 20;
  std::vector<char> rest((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
  if (rest.size() > kMaxReplay) {
    error = path + " claims more than 1 MiB of input";
    return false;
  }
  input.data.assign(rest.begin(), rest.end());
  return true;
}

}  // namespace

int main(int argc, char** argv) {
  Options options;
  if (!parseOptions(argc, argv, options)) {
    usage();
    return 1;
  }


  if (options.help || argc == 1 ||
      (options.driver.empty() && options.scan_directory.empty() && !options.ui_preview)) {
    usage();
    return options.help ? 0 : 1;
  }

  // ── dashboard preview ──────────────────────────────────────
  // Draws one frame from a synthetic campaign. Exists so the layout can be
  // checked over a pipe, where the real dashboard deliberately disables itself.
  if (options.ui_preview) {
    Snapshot snapshot;
    snapshot.driver = "nvhda64v.sys";
    snapshot.base = "0x1C0000000";
    snapshot.dispatch = "0x1C0004210";
    snapshot.image_size = "0x1E2000";
    snapshot.devices = 1;
    snapshot.executions = 18422;
    snapshot.target = 200000;
    snapshot.edges = 317;
    snapshot.corpus = 42;
    snapshot.ioctls = 63;
    snapshot.codes = 11;
    snapshot.seeds = 11;
    snapshot.stalls = 3;
    snapshot.rate = 214;
    snapshot.elapsed = 86.0;
    snapshot.seed = 1;
    snapshot.out = "shinigami-out";
    snapshot.phase = "fuzz";
    snapshot.heat.assign(64, 0);
    for (std::size_t index = 0; index < snapshot.heat.size(); ++index) {
      // A shape with a busy middle and two hot bands: enough to prove the row
      // is colouring by density rather than drawing a constant bar.
      const int level = static_cast<int>((index * 37) % 11);
      snapshot.heat[index] = static_cast<std::uint8_t>(std::min(255, level * 26));
    }
    snapshot.code_hits.assign(11, 2);
    snapshot.code_hits[3] = 1;
    snapshot.code_hits[7] = 0;
    snapshot.events = {
        "+7 edges   0x00222004   48 bytes",
        "+2 edges   0x0022A00C   12 bytes",
        "+5 edges   0x0022E010   64 bytes",
        "s seed   0x0022A004 (FILE_DEVICE_UNKNOWN, METHOD_OUT_DIRECT, FILE_ANY_ACCESS, function 2049)",
        "+1 edges   0x00226018   4 bytes",
        "+9 edges   0x00222004   96 bytes",
        "! memory-fault@0x1A20:2   ioctl 0x00222004   8b",
        "+3 edges   0x0022A010   20 bytes",
    };
    CrashLine first;
    first.signature = "memory-fault@0x1A20:2";
    first.access = "write 4b @ 0x0";
    first.ioctl = "0x00222004";
    first.input_size = 8;
    first.reproducible = true;
    CrashLine second;
    second.signature = "wild-jump@0x3C10:3";
    second.access = "jump -> 0x414141414141";
    second.ioctl = "0x0022A00C";
    second.input_size = 4;
    second.reproducible = true;
    snapshot.crashes = {first, second};
    Dashboard preview;
    preview.seedPreviewRates(214);
    std::printf("%s", preview.compose(snapshot, 118, 40).c_str());
    return 0;
  }
  std::printf("shinigami 1.0.0 — driver IOCTL fuzzer (Unicorn %u.%u)\n", UC_API_MAJOR,
              UC_API_MINOR);

  std::string error;

  // ── scan mode ──────────────────────────────────────────────
  if (!options.scan_directory.empty()) {
    std::error_code status;
    if (!fs::is_directory(options.scan_directory, status)) {
      std::fprintf(stderr, "shinigami: '%s' is not a directory\n", options.scan_directory.c_str());
      return 1;
    }

    std::vector<fs::path> images;
    for (const auto& entry : fs::directory_iterator(options.scan_directory, status)) {
      if (!entry.is_regular_file()) continue;
      std::string extension = entry.path().extension().string();
      std::transform(extension.begin(), extension.end(), extension.begin(),
                     [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
      if (extension == ".sys") images.push_back(entry.path());
    }
    std::sort(images.begin(), images.end());
    if (images.empty()) {
      std::fprintf(stderr, "shinigami: no .sys files under '%s'\n",
                   options.scan_directory.c_str());
      return 1;
    }
    if (!ensureDirectory(options.out, error)) {
      std::fprintf(stderr, "shinigami: %s\n", error.c_str());
      return 1;
    }

    std::printf("\nscan      %s\n", options.scan_directory.c_str());
    std::printf("probing   every image for an IRP_MJ_DEVICE_CONTROL surface\n\n");

    struct Row {
      std::string name;
      std::string note;
      std::size_t ioctls{0};
      std::size_t candidates{0};
      std::string entry_status;
    };
    std::vector<Row> rows;

    for (const fs::path& path : images) {
      PeImage image;
      if (!image.parse(path.string(), error)) continue;

      Harness::Options harness_options;
      harness_options.timeout_ms = options.timeout_ms;
      harness_options.max_instructions = options.max_instructions;
      harness_options.user_requestor = !options.kernel_requestor;

      Harness harness(image, harness_options);
      if (!harness.prepare(error)) continue;

      FuzzInput probe;
      const Harness::Run run = harness.execute(probe);

      Row row;
      row.name = path.filename().string();
      std::printf("  %-36s ", row.name.c_str());
      std::fflush(stdout);

      switch (run.outcome) {
        case Harness::Outcome::NotDispatched:
          row.note = "no device-control handler";
          break;
        case Harness::Outcome::EntryFailed:
          row.note = "entry failed";
          break;
        case Harness::Outcome::SetupError:
          row.note = "unmappable";
          break;
        case Harness::Outcome::Returned:
        case Harness::Outcome::ProbeViolation:
        case Harness::Outcome::Stalled: {
          const std::vector<std::uint32_t> candidates =
              options.ioctls.empty() ? harvestIoctls(image, 256, harness.deviceTypes())
                                     : options.ioctls;
          row.candidates = candidates.size();
          row.ioctls =
              distinguishIoctls(harness, candidates, false,
                                [](std::size_t, std::size_t, std::uint32_t, bool,
                                   std::uint32_t) {})
                  .codes.size();
          row.entry_status = statusText(run.status);
          row.note = std::to_string(row.ioctls) + " ioctls";
          if (row.candidates != row.ioctls) {
            row.note += " (" + std::to_string(row.candidates) + " candidates)";
          }
          break;
        }
        default:
          row.note = "crashed on an empty request";
          break;
      }

      std::printf("%s\n", row.note.c_str());
      rows.push_back(row);
    }

    std::size_t live = 0;
    for (const Row& row : rows) {
      if (row.ioctls > 0) ++live;
    }

    std::printf("\n%zu of %zu images expose an IOCTL surface.\n", live, rows.size());
    if (live > 0) {
      std::printf("run one directly for a full campaign, e.g.\n  shinigami --driver "
                  "\"%s\" --iterations %llu\n",
                  (fs::path(options.scan_directory) / ([&] {
                     for (const Row& row : rows) {
                       if (row.ioctls > 0) return row.name;
                     }
                     return std::string();
                   }())).string().c_str(),
                  static_cast<unsigned long long>(options.iterations));
    }

    std::ostringstream table;
    table << "| driver | ioctls | candidates | entry status |\n|---|---|---|---|\n";
    for (const Row& row : rows) {
      if (row.ioctls == 0) continue;
      table << "| `" << row.name << "` | " << row.ioctls << " | " << row.candidates << " | "
            << row.entry_status << " |\n";
    }
    const fs::path table_path = fs::path(options.out) / "scan.md";
    if (!writeTextFile(table_path.string(), table.str(), error)) {
      std::fprintf(stderr, "shinigami: %s\n", error.c_str());
      return 1;
    }
    std::printf("wrote     %s\n", table_path.string().c_str());
    return 0;
  }

  // ── single-driver campaign ─────────────────────────────────
  PeImage image;
  if (!image.parse(options.driver, error)) {
    std::fprintf(stderr, "shinigami: %s\n", error.c_str());
    return 1;
  }

  Harness::Options harness_options;
  harness_options.timeout_ms = options.timeout_ms;
  harness_options.max_instructions = options.max_instructions;
  harness_options.user_requestor = !options.kernel_requestor;

  Harness harness(image, harness_options);
  if (!harness.prepare(error)) {
    std::fprintf(stderr, "shinigami: %s\n", error.c_str());
    return 1;
  }

  const std::string driver_name = fs::path(options.driver).filename().string();

  // ── probe ──────────────────────────────────────────────────
  FuzzInput probe;
  const Harness::Run probe_run = harness.execute(probe);
  if (probe_run.outcome == Harness::Outcome::NotDispatched) {
    std::printf("\n%s", image.summary().c_str());
    std::printf("\nresult    nothing to fuzz -- MajorFunction[IRP_MJ_DEVICE_CONTROL] is null\n");
    return 1;
  }
  if (probe_run.outcome == Harness::Outcome::SetupError ||
      probe_run.outcome == Harness::Outcome::EntryFailed) {
    std::printf("\n%s", image.summary().c_str());
    for (const std::string& warning : harness.warnings()) {
      std::printf("warning   %s\n", warning.c_str());
    }
    std::printf("\nresult    %s -- %s\n", Harness::outcomeName(probe_run.outcome),
                probe_run.detail.c_str());
    return 1;
  }

  const std::vector<std::uint32_t> ioctls =
      options.ioctls.empty() ? harvestIoctls(image, 256, harness.deviceTypes()) : options.ioctls;

  if (options.harvest_only || options.list_ioctls) {
    std::printf("\n%s", image.summary().c_str());
    for (std::uint32_t device : uniqueDevices(harness.deviceTypes())) {
      std::printf("device    %s\n", describeDevice(device).c_str());
    }
    for (const std::string& warning : harness.warnings()) {
      std::printf("warning   %s\n", warning.c_str());
    }
    std::printf("\nioctls    %zu harvested from the image\n", ioctls.size());
    for (std::uint32_t code : ioctls) std::printf("  %s\n", describeIoctl(code).c_str());
    if (options.harvest_only) return 0;
  }

  // ── output directories ─────────────────────────────────────
  const fs::path out = options.out;
  const fs::path corpus_dir = out / "corpus";
  const fs::path crash_dir = out / "crashes";
  if (!ensureDirectory(corpus_dir.string(), error) || !ensureDirectory(crash_dir.string(), error)) {
    std::fprintf(stderr, "shinigami: %s\n", error.c_str());
    return 1;
  }

  // ── replay ─────────────────────────────────────────────────
  // One saved input, executed again and again. This exists because a failure
  // that needs the mutator to find it is expensive to chase: when a run dies
  // partway through a campaign, the input that killed it is on disk and a
  // plain `--replay` loop says in seconds whether that input is the cause or
  // the run was already sick before it arrived.
  if (!options.replay.empty()) {
    FuzzInput input;
    if (!readReplayFile(options.replay, input, error)) {
      std::fprintf(stderr, "shinigami: %s\n", error.c_str());
      return 1;
    }
    std::printf("replay    %s\n", options.replay.c_str());
    std::printf("ioctl     %s\n", describeIoctl(input.ioctl).c_str());
    std::printf("input     %zu bytes, output %u bytes\n", input.data.size(),
                input.output_length);
    std::uint64_t host_faults = 0;
    for (std::uint64_t run = 0; run < options.iterations; ++run) {
      const Harness::Run outcome = harness.execute(input);
      if (run == 0) {
        std::printf("outcome   %s -- %s\n", Harness::outcomeName(outcome.outcome),
                    outcome.signature().c_str());
        std::fflush(stdout);
      }
      if (outcome.outcome == Harness::Outcome::HarnessFault) {
        if (host_faults == 0) {
          std::printf("  host fault at run %llu: %s\n",
                      static_cast<unsigned long long>(run), outcome.detail.c_str());
        }
        ++host_faults;
      }
      if ((run + 1) % 100 == 0) {
        std::printf("  run %llu\n", static_cast<unsigned long long>(run + 1));
        std::fflush(stdout);
      }
    }
    if (host_faults == 0) {
      std::printf("replayed  %llu executions, no host fault\n",
                  static_cast<unsigned long long>(options.iterations));
      return 0;
    }
    // A clean reproduction here means the input is the trigger; an intermittent
    // one means the process was already unhealthy when the input arrived.
    std::printf("replayed  %llu executions, %llu host fault(s)\n",
                static_cast<unsigned long long>(options.iterations),
                static_cast<unsigned long long>(host_faults));
    return 3;
  }

  // ── campaign ───────────────────────────────────────────────
  std::vector<std::uint8_t> seen(Harness::kBitmapSize, 0);
  Corpus corpus;
  Triage triage(harness);

  Campaign result;
  result.dispatched = true;
  result.ioctls = ioctls.size();

  std::set<std::string> signatures;
  std::deque<std::string> events;
  std::deque<CrashLine> feed;

  Dashboard dashboard;
  if (!options.no_tui && !options.quiet) dashboard.open();
  const bool live = dashboard.active();

  if (!live && !options.quiet) {
    std::printf("\n%s", image.summary().c_str());
    for (const std::string& warning : harness.warnings()) {
      std::printf("warning   %s\n", warning.c_str());
    }
    std::printf("dispatch  MajorFunction[IRP_MJ_DEVICE_CONTROL] = %s\n",
                hex(harness.dispatchAddress()).c_str());
    for (std::uint32_t device : uniqueDevices(harness.deviceTypes())) {
      std::printf("device    %s\n", describeDevice(device).c_str());
    }
  }

  RateMeter meter;
  const std::uint64_t started = nowMs();

  Snapshot snapshot;
  snapshot.driver = driver_name;
  snapshot.base = hex(harness.imageBase());
  snapshot.dispatch = hex(harness.dispatchAddress());
  snapshot.image_size = hex(harness.imageSize());
  snapshot.devices = uniqueDevices(harness.deviceTypes()).size();
  snapshot.target = options.iterations;
  snapshot.ioctls = result.ioctls;
  snapshot.seed = options.seed;
  snapshot.out = options.out;

  // One entry per distinguished code, in the order the distinction pass kept
  // them, so the dashboard's ruler can show which codes the campaign has
  // actually exercised. Filled immediately after the pass.
  std::map<std::uint32_t, std::size_t> code_index;
  std::vector<std::uint8_t> code_state;

  auto refresh = [&](bool force) {
    if (!live) return;
    const std::uint64_t now = nowMs();
    meter.sample(result.executions, now);

    snapshot.executions = result.executions;
    snapshot.edges = result.edges;
    snapshot.corpus = corpus.size();
    snapshot.seeds = result.seeds;
    snapshot.codes = result.codes;
    snapshot.code_hits = code_state;
    snapshot.stalls = result.stalls;
    snapshot.rate = meter.rate;
    snapshot.elapsed = static_cast<double>(now - started) / 1000.0;
    snapshot.events.assign(events.begin(), events.end());
    snapshot.crashes.assign(feed.begin(), feed.end());

    // Coverage heat: 64 buckets across the edge bitmap, scaled to the busiest
    // bucket so the row shows the shape of the discovery, not its magnitude --
    // the magnitude is already on the counters line above it.
    constexpr std::size_t kHeatBuckets = 64;
    std::vector<std::uint32_t> raw(kHeatBuckets, 0);
    const std::size_t span = Harness::kBitmapSize / kHeatBuckets;
    const std::uint8_t* bitmap = harness.bitmap();
    for (std::size_t bucket = 0; bucket < kHeatBuckets; ++bucket) {
      std::uint32_t count = 0;
      for (std::size_t index = 0; index < span; ++index) {
        if (bitmap[bucket * span + index] != 0) ++count;
      }
      raw[bucket] = count;
    }
    const std::uint32_t peak = *std::max_element(raw.begin(), raw.end());
    snapshot.heat.resize(kHeatBuckets);
    for (std::size_t bucket = 0; bucket < kHeatBuckets; ++bucket) {
      snapshot.heat[bucket] =
          peak == 0 ? 0 : static_cast<std::uint8_t>(raw[bucket] * 255u / peak);
    }

    dashboard.draw(snapshot, force);
  };

  // Set by the operator, read once. When it names a file, every input is
  // written there before it runs, so a campaign that dies partway through
  // leaves its last input behind and `--replay` can pick it up instead of
  // re-fuzzing to find the same bytes again.
  std::string dump_path;
  if (const char* requested = std::getenv("SHINIGAMI_DUMP")) dump_path = requested;

  auto record = [&](const FuzzInput& input, const std::string& origin) {
    if (!dump_path.empty()) {
      std::string ignored;
      writeReplayFile(dump_path, input, ignored);
    }
    const Harness::Run run = harness.execute(input);
    ++result.executions;

    if (run.outcome == Harness::Outcome::HarnessFault) {
      // Checked before the bitmap is folded: an execution the host had to
      // abandon halfway leaves a partly-written coverage map, and crediting
      // those edges would seed the corpus with an input that never really ran.
      ++result.host_faults;
      std::ostringstream line;
      line << "x host-fault   " << hex(input.ioctl) << "   " << run.detail;
      events.push_back(line.str());
      while (events.size() > 64) events.pop_front();
      if (!live) std::printf("\n  host-fault  %s\n", run.detail.c_str());
      return;
    }

    const std::size_t fresh = foldCoverage(harness.bitmap(), seen);

    // Ruler state: 1 once the code has been tried, 2 once trying it reached an
    // edge nothing else had. Nothing here decides whether to keep the input --
    // that is foldCoverage's answer alone -- it only feeds the display.
    const auto slot = code_index.find(input.ioctl);
    if (slot != code_index.end()) {
      std::uint8_t& state = code_state[slot->second];
      state = static_cast<std::uint8_t>(std::max<int>(state, fresh > 0 ? 2 : 1));
    }

    if (fresh > 0) {
      corpus.add(input, origin, fresh);
      if (fresh >= 3) {
        std::ostringstream line;
        line << "+" << fresh << " edges   " << hex(input.ioctl) << "   "
             << input.data.size() << " bytes";
        events.push_back(line.str());
        while (events.size() > 64) events.pop_front();
      }
    }
    result.edges = countCoverage(seen);

    if (run.outcome == Harness::Outcome::Stalled) ++result.stalls;

    if (!run.crashed()) {
      if (options.verbose && fresh > 0) {
        std::printf("  +%-3zu %s  %s\n", fresh, hex(input.ioctl).c_str(),
                    Harness::outcomeName(run.outcome));
      }
      return;
    }
    if (signatures.count(run.signature()) != 0) return;

    CrashRecord crash;
    if (!triage.reproduce(input, crash)) {
      if (options.verbose) {
        std::printf("  unstable  %s (%s) -- dropped\n", run.signature().c_str(),
                    run.detail.c_str());
      }
      return;
    }
    if (options.minimize) triage.minimize(crash);
    signatures.insert(crash.signature);
    result.crashes.push_back(crash);
    writeCrash(crash_dir.string(), result.crashes.size(), crash, error);

    CrashLine entry;
    entry.signature = crash.signature;
    entry.access = faultText(crash);
    entry.ioctl = hex(crash.input.ioctl);
    entry.input_size = crash.input.data.size();
    entry.reproducible = crash.reproducible;
    feed.push_back(entry);
    while (feed.size() > 32) feed.pop_front();

    {
      std::ostringstream line;
      line << "! " << crash.signature << "   ioctl " << hex(crash.input.ioctl) << "   "
           << crash.input.data.size() << "b";
      events.push_back(line.str());
      while (events.size() > 64) events.pop_front();
    }

    if (!live) {
      std::printf("\n  crash     %s\n", crash.signature.c_str());
      std::printf("  ioctl     %s\n", describeIoctl(crash.input.ioctl).c_str());
      std::printf("  input     %zu bytes (was %zu, %zu runs to shrink)\n", crash.input.data.size(),
                  crash.original_length, crash.minimization_runs);
      if (crash.fault_access != 3) {
        std::printf("  fault     %s of %u byte(s) at %s\n",
                    accessText(crash.fault_access).c_str(), crash.fault_size,
                    hex(crash.fault_address).c_str());
      }
      std::printf("  at        image rva %s\n", hex(crash.fault_rva).c_str());
    }
    refresh(true);
  };

  // Seeds. Harvesting is a pattern scan, so on a large driver most candidates
  // are immediates that only look like IOCTLs. distinguishIoctls() settles it by
  // running each one; what survives becomes the corpus the mutator draws from.
  //
  // This is the second-longest phase of a run and it used to look like a hang.
  // The dashboard is already open, so the reporter draws each candidate as it
  // lands and the phase clock in the throughput row keeps moving.
  snapshot.phase = "distinguish";
  snapshot.phase_total = ioctls.size();
  refresh(true);

  const Distinction distinction = distinguishIoctls(
      harness, ioctls, options.verbose && !live,
      [&](std::size_t done, std::size_t total, std::uint32_t code, bool kept, std::uint32_t status) {
        ++result.executions;
        snapshot.phase_done = done;
        snapshot.phase_total = total;
        if (kept) {
          std::ostringstream line;
          line << "s code   " << describeIoctl(code) << "   " << statusText(status);
          events.push_back(line.str());
          while (events.size() > 64) events.pop_front();
        }
        refresh(false);
      });
  result.codes = distinction.codes.size();

  if (distinction.codes.empty()) {
    dashboard.close();
    std::printf("\nresult    nothing to fuzz -- the device-control handler answers %s for every "
                "code tried\n",
                statusText(distinction.control_status).c_str());
    return 1;
  }

  for (std::size_t index = 0; index < distinction.codes.size(); ++index) {
    code_index[distinction.codes[index]] = index;
  }
  code_state.assign(distinction.codes.size(), 0);

  snapshot.phase = "seed";
  snapshot.phase_total = distinction.codes.size();
  result.codes = distinction.codes.size();

  for (std::uint32_t code : distinction.codes) {
    FuzzInput seed;
    seed.ioctl = code;
    harness.execute(seed);
    ++result.executions;
    const std::size_t fresh = foldCoverage(harness.bitmap(), seen);
    corpus.add(seed, "seed", fresh);
    ++result.seeds;
    ++snapshot.phase_done;

    std::ostringstream line;
    line << "s seed   " << describeIoctl(code);
    events.push_back(line.str());
    while (events.size() > 64) events.pop_front();
    refresh(false);
  }
  result.edges = countCoverage(seen);
  snapshot.phase = "fuzz";
  snapshot.phase_done = 0;
  snapshot.phase_total = 0;
  snapshot.codes = result.codes;
  // The seeding loop adds one corpus entry per code before the mutator has run
  // once, so the ruler starts at "hit" rather than at "untouched" -- which is
  // the truth: every one of these has now been sent.
  for (std::size_t index = 0; index < code_state.size(); ++index) {
    if (code_state[index] == 0) code_state[index] = 1;
  }
  refresh(true);

  Mutator mutator(options.seed, distinction.codes);

  std::vector<FuzzInput> parents;
  parents.reserve(corpus.size());
  for (const CorpusEntry& entry : corpus.entries()) parents.push_back(entry.input);

  if (!live && !options.quiet) {
    std::printf("\nseeded    %zu of %zu harvested codes distinguished from an unknown request\n",
                result.seeds, ioctls.size());
    std::printf("running   %llu executions, seed %llu\n\n",
                static_cast<unsigned long long>(options.iterations),
                static_cast<unsigned long long>(options.seed));
  }

  for (std::uint64_t iteration = 0; iteration < options.iterations; ++iteration) {
    if (parents.empty()) {
      FuzzInput seed;
      seed.ioctl = distinction.codes.front();
      parents.push_back(seed);
    }

    const FuzzInput& base = parents[static_cast<std::size_t>(iteration) % parents.size()];
    const std::size_t before = corpus.size();
    record(mutator.mutate(base, parents), "mutate");

    if (corpus.size() != before) {
      parents.clear();
      for (const CorpusEntry& entry : corpus.entries()) parents.push_back(entry.input);
    }

    refresh(false);

    if (options.budget_ms != 0 && nowMs() - started >= options.budget_ms) break;

    if (!live && !options.quiet && (iteration + 1) % 2000 == 0) {
      std::printf("  runs %6llu   edges %5zu   corpus %4zu   crashes %zu\n",
                  static_cast<unsigned long long>(iteration + 1), result.edges, corpus.size(),
                  result.crashes.size());
      std::fflush(stdout);
    }
  }

  refresh(true);
  dashboard.close();

  corpus.save(corpus_dir.string(), error);

  // ── report ─────────────────────────────────────────────────
  std::ostringstream report;
  report << "{\n";
  report << "  \"driver\": \"" << jsonString(options.driver) << "\",\n";
  report << "  \"seed\": " << options.seed << ",\n";
  report << "  \"executions\": " << result.executions << ",\n";
  report << "  \"ioctls\": " << result.ioctls << ",\n";
  report << "  \"seeds\": " << result.seeds << ",\n";
  report << "  \"edges\": " << result.edges << ",\n";
  report << "  \"corpus\": " << corpus.size() << ",\n";
  report << "  \"stalls\": " << result.stalls << ",\n";
  report << "  \"host_faults\": " << result.host_faults << ",\n";
  report << "  \"crashes\": [\n";
  for (std::size_t index = 0; index < result.crashes.size(); ++index) {
    const CrashRecord& crash = result.crashes[index];
    report << "    {\"signature\": \"" << jsonString(crash.signature) << "\", \"ioctl\": \""
           << hex(crash.input.ioctl) << "\", \"rva\": \"" << hex(crash.fault_rva)
           << "\", \"reproducible\": " << (crash.reproducible ? "true" : "false") << "}";
    report << (index + 1 < result.crashes.size() ? ",\n" : "\n");
  }
  report << "  ]\n";
  report << "}\n";

  const fs::path report_path = out / "report.json";
  writeTextFile(report_path.string(), report.str(), error);

  std::printf("\n%s\n", driver_name.c_str());
  std::printf("executions  %zu\n", result.executions);
  std::printf("edges       %zu distinct\n", result.edges);
  std::printf("corpus      %zu inputs\n", corpus.size());
  std::printf("stalls      %zu (budget exhausted)\n", result.stalls);
  if (result.host_faults != 0) {
    std::printf("host faults %zu (emulator abandoned the engine; see report.json)\n",
                result.host_faults);
  }
  std::printf("crashes     %zu\n", result.crashes.size());
  std::printf("wrote       %s\n", report_path.string().c_str());
  std::printf("            %s\n", crash_dir.string().c_str());

  return result.crashes.empty() ? 0 : 2;
}
