#include "ui.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace {

// 256-colour palette, picked to sit next to the portfolio: oxblood borders,
// one bright red for anything that needs the eye, everything else muted.
// Held as std::string so `kReset + something` concatenates instead of doing
// pointer arithmetic on the literal.
const std::string kReset = "\x1b[0m";
const std::string kBorder = "\x1b[38;5;88m";
const std::string kLabel = "\x1b[38;5;244m";
const std::string kValue = "\x1b[97m";
const std::string kAccent = "\x1b[38;5;203m";
const std::string kHot = "\x1b[38;5;196m";
const std::string kDim = "\x1b[38;5;238m";
const std::string kGood = "\x1b[38;5;113m";
const std::string kGold = "\x1b[38;5;179m";

// Decodes one UTF-8 sequence starting at `i`, advancing past it. Returns the
// code point, or 0xFFFD for a malformed byte (and consumes exactly one byte, so
// a bad sequence cannot stall the caller).
std::uint32_t decode(const std::string& text, std::size_t& i) {
  const unsigned char lead = static_cast<unsigned char>(text[i]);
  std::size_t length = 0;
  std::uint32_t point = 0;
  if (lead < 0x80) {
    ++i;
    return lead;
  } else if ((lead & 0xE0) == 0xC0) {
    length = 2;
    point = lead & 0x1Fu;
  } else if ((lead & 0xF0) == 0xE0) {
    length = 3;
    point = lead & 0x0Fu;
  } else if ((lead & 0xF8) == 0xF0) {
    length = 4;
    point = lead & 0x07u;
  } else {
    ++i;
    return 0xFFFD;
  }
  if (i + length > text.size()) {
    ++i;
    return 0xFFFD;
  }
  for (std::size_t k = 1; k < length; ++k) {
    const unsigned char next = static_cast<unsigned char>(text[i + k]);
    if ((next & 0xC0) != 0x80) {
      ++i;
      return 0xFFFD;
    }
    point = (point << 6) | (next & 0x3Fu);
  }
  i += length;
  return point;
}

// Display width of one code point. Every glyph in this file is single width
// except the kanji in the banner, and a frame one cell off at the title drags
// the right border in by the same amount on every row below it. The ranges are
// the East Asian Wide and Fullwidth blocks; anything not listed is one cell.
int cellWidth(std::uint32_t point) {
  if (point >= 0x1100 &&
      (point <= 0x115F || point == 0x2329 || point == 0x232A ||
       (point >= 0x2E80 && point <= 0xA4CF && point != 0x303F) ||
       (point >= 0xAC00 && point <= 0xD7A3) || (point >= 0xF900 && point <= 0xFAFF) ||
       (point >= 0xFE10 && point <= 0xFE19) || (point >= 0xFE30 && point <= 0xFE6F) ||
       (point >= 0xFF00 && point <= 0xFF60) || (point >= 0xFFE0 && point <= 0xFFE6) ||
       (point >= 0x1F300 && point <= 0x1F64F) || (point >= 0x1F900 && point <= 0x1F9FF) ||
       (point >= 0x20000 && point <= 0x3FFFD))) {
    return 2;
  }
  return 1;
}

// Skips an ANSI CSI sequence in place. Returns false when no sequence starts
// here, which is the common case.
bool skipAnsi(const std::string& text, std::size_t& i) {
  if (i >= text.size() || static_cast<unsigned char>(text[i]) != 0x1B) return false;
  ++i;
  if (i < text.size() && text[i] == '[') {
    ++i;
    while (i < text.size() && std::isalpha(static_cast<unsigned char>(text[i])) == 0) ++i;
    if (i < text.size()) ++i;  // consume the final letter
  }
  return true;
}

// Every glyph used below is measured in terminal cells, not bytes and not code
// points. Byte length overcounts by two per box char, and code-point counting
// undercounts the wide kanji in the banner. ANSI escapes occupy no cells at
// all, and forgetting that is the classic way to end up with a frame whose
// padded rows have unequal widths.
std::size_t cells(const std::string& text) {
  std::size_t count = 0;
  for (std::size_t i = 0; i < text.size();) {
    if (skipAnsi(text, i)) continue;
    count += static_cast<std::size_t>(cellWidth(decode(text, i)));
  }
  return count;
}

std::string repeat(const char* unit, std::size_t count) {
  std::string text;
  text.reserve(count * std::strlen(unit));
  for (std::size_t i = 0; i < count; ++i) text += unit;
  return text;
}

// Cuts a coloured string at a cell boundary, keeping the escapes that came
// before the cut. A long driver path or a long decoded IOCTL is the normal
// case, and letting one through would shove the right border off the screen.
// A wide glyph that would straddle the cut is dropped rather than halved:
// half a kanji renders as a replacement box and offends the eye.
std::string truncateTo(const std::string& text, std::size_t width) {
  std::size_t cells_seen = 0;
  std::size_t i = 0;
  while (i < text.size()) {
    if (skipAnsi(text, i)) continue;
    const std::size_t start = i;
    const int advance = cellWidth(decode(text, i));
    if (cells_seen + static_cast<std::size_t>(advance) > width) {
      i = start;
      break;
    }
    cells_seen += static_cast<std::size_t>(advance);
  }
  return text.substr(0, i) + kReset;
}

std::string padRight(const std::string& text, std::size_t width) {
  const std::size_t have = cells(text);
  if (have == width) return text;
  if (have > width) return truncateTo(text, width);
  return text + std::string(width - have, ' ');
}

std::string padLeft(const std::string& text, std::size_t width) {
  const std::size_t have = cells(text);
  if (have >= width) return text;
  return std::string(width - have, ' ') + text;
}

std::string clock(double seconds) {
  const long long total = static_cast<long long>(seconds);
  char buffer[32];
  std::snprintf(buffer, sizeof(buffer), "%02lld:%02lld", total / 60, total % 60);
  return buffer;
}

std::string thousands(std::uint64_t value) {
  std::string digits = std::to_string(value);
  std::string out;
  int count = 0;
  for (auto it = digits.rbegin(); it != digits.rend(); ++it) {
    if (count != 0 && count % 3 == 0) out.push_back(',');
    out.push_back(*it);
    ++count;
  }
  std::reverse(out.begin(), out.end());
  return out;
}

// Eight-level bar. The index is scaled against the window peak rather than an
// absolute, because a campaign that holds a steady 200/s should draw a full
// trace and one that spikes to 900/s should not flatten everything below it.
std::string sparkline(const std::deque<double>& rates, std::size_t width) {
  static const char* kLevels[] = {"▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"};
  if (rates.empty() || width == 0) return kBorder + repeat("─", width) + kReset;

  std::deque<double> window = rates;
  while (window.size() > width) window.pop_front();

  const double peak = std::max(1.0, *std::max_element(window.begin(), window.end()));
  std::string text = kBorder;
  // Pad on the left so the trace grows towards the right like a real plot.
  for (std::size_t i = window.size(); i < width; ++i) text += "─";
  for (double value : window) {
    const double scaled = value / peak * 7.0;
    const int level = std::clamp(static_cast<int>(scaled + 0.5), 0, 7);
    text += kLevels[level];
  }
  return text + kReset;
}

// Coverage density across the edge bitmap. One glyph per bucket: a flat row
// means the fuzzer is working one region of the driver, a spread row means it
// has walked into new code.
std::string heatStrip(const std::vector<std::uint8_t>& heat, std::size_t width) {
  static const char* kLevels[] = {"▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"};
  if (heat.empty() || width == 0) return kDim + repeat("─", width) + kReset;

  std::string text;
  for (std::size_t i = 0; i < width; ++i) {
    const std::size_t index = i * heat.size() / width;
    const int level = std::clamp(static_cast<int>(heat[index]) * 8 / 256, 0, 7);
    text += (level == 0 ? kDim : level < 3 ? kBorder : level < 6 ? kAccent : kHot);
    text += kLevels[level];
  }
  return text + kReset;
}

// One cell per distinguished IOCTL. Three states: never executed, executed,
// executed and reached an edge nothing else had. It is the smallest honest
// answer to "is the mutator touching the codes the driver actually serves".
std::string codeRuler(const std::vector<std::uint8_t>& hits, std::size_t width) {
  if (hits.empty() || width == 0) return kDim + repeat("─", width) + kReset;

  std::string text;
  if (hits.size() <= width) {
    for (std::uint8_t state : hits) {
      if (state == 0) text += kDim + "░" + kReset;
      else if (state == 1) text += kAccent + "▒" + kReset;
      else text += kHot + "█" + kReset;
    }
    text += std::string(width - hits.size(), ' ');
    return text;
  }

  // More codes than columns: each column reports the best state it covers, so
  // a burst of activity in one region stays visible at any width.
  for (std::size_t i = 0; i < width; ++i) {
    const std::size_t begin = i * hits.size() / width;
    const std::size_t end = std::max(begin + 1, (i + 1) * hits.size() / width);
    std::uint8_t best = 0;
    for (std::size_t index = begin; index < end && index < hits.size(); ++index) {
      best = std::max(best, hits[index]);
    }
    if (best == 0) text += kDim + "░" + kReset;
    else if (best == 1) text += kAccent + "▒" + kReset;
    else text += kHot + "█" + kReset;
  }
  return text;
}

// A four-frame spinner for the phases that are not the fuzzing loop. Without it
// a distinguish pass over sixty codes looks like a hang.
std::string spinner(double seconds) {
  static const char* kFrames[] = {"◐", "◓", "◑", "◒"};
  const int index = static_cast<int>(seconds * 8.0) % 4;
  return kAccent + kFrames[index] + kReset;
}

std::uint64_t nowMs() {
  using namespace std::chrono;
  return static_cast<std::uint64_t>(
      duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

void emit(const std::string& text) {
  std::fwrite(text.data(), 1, text.size(), stdout);
}

}  // namespace

Dashboard::~Dashboard() { close(); }

bool Dashboard::terminalAvailable() {
#ifdef _WIN32
  HANDLE handle = GetStdHandle(STD_OUTPUT_HANDLE);
  DWORD mode = 0;
  return GetConsoleMode(handle, &mode) != 0;
#else
  return isatty(fileno(stdout)) != 0;
#endif
}

bool Dashboard::open() {
  // Recording a demo means redirecting stdout, which is exactly the case the
  // terminal check rejects. The override is explicit so nothing turns the
  // dashboard on by accident in a log file.
  const bool forced = std::getenv("SHINIGAMI_FORCE_TUI") != nullptr;

#ifdef _WIN32
  HANDLE handle = GetStdHandle(STD_OUTPUT_HANDLE);
  DWORD mode = 0;
  if (!GetConsoleMode(handle, &mode)) {
    if (!forced) return false;
  } else if (!SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING |
                                           ENABLE_PROCESSED_OUTPUT)) {
    if (!forced) return false;
  }
  SetConsoleOutputCP(CP_UTF8);
#else
  if (!forced && isatty(fileno(stdout)) == 0) return false;
#endif

  active_ = true;
  // Alternate screen, cursor parked out of sight, and a reset so a previous
  // program's colours cannot bleed into the frame.
  emit("\x1b[?1049h\x1b[?25l\x1b[0m\x1b[2J");
  cursor_hidden_ = true;
  last_draw_ms_ = 0;
  return true;
}

void Dashboard::close() {
  if (!active_) return;
  emit("\x1b[0m");
  if (cursor_hidden_) emit("\x1b[?25h");
  emit("\x1b[?1049l");
  std::fflush(stdout);
  active_ = false;
  cursor_hidden_ = false;
}

void Dashboard::draw(const Snapshot& snapshot, bool force) {
  if (!active_) return;

  const std::uint64_t now = nowMs();
  if (!force && now - last_draw_ms_ < 66) return;  // about fifteen frames a second

  // A new crash lights the whole frame for a moment. It is the only animation
  // in here that exists purely to make sure the finding is seen.
  if (snapshot.crashes.size() > last_crash_count_) {
    if (!snapshot.crashes.empty() && last_crash_count_ != 0) flash_until_ms_ = now + 400;
    last_crash_count_ = snapshot.crashes.size();
  }
  last_draw_ms_ = now;

#ifdef _WIN32
  CONSOLE_SCREEN_BUFFER_INFO info;
  if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &info)) {
    width_ = std::max<int>(40, info.srWindow.Right - info.srWindow.Left + 1);
    height_ = std::max<int>(12, info.srWindow.Bottom - info.srWindow.Top + 1);
  }
#endif

  rates_.push_back(snapshot.rate);
  while (rates_.size() > 160) rates_.pop_front();

  // The frame is written in one call: a partial flush makes the terminal paint
  // half a dashboard and then jump, which is worse than no dashboard.
  emit("\x1b[H" + compose(snapshot, width_, height_));
  std::fflush(stdout);
}

void Dashboard::seedPreviewRates(double rate) {
  rates_.clear();
  // A deterministic wobble: a flat line proves nothing about whether the plot
  // works, and a random one would make the preview different every run.
  for (int index = 0; index < 56; ++index) {
    const double wave = (index * 37) % 11;
    rates_.push_back(rate * (0.82 + wave * 0.032));
  }
}

std::string Dashboard::compose(const Snapshot& snapshot, int width, int height) const {
  width = std::max(46, width - 1);  // leave the last column alone; conhost wraps there
  height = std::max(18, height);

  const int inner = width - 4;
  const bool flashing = flash_until_ms_ != 0 && nowMs() < flash_until_ms_;
  const std::string& edge_color = flashing ? kHot : kBorder;

  std::string out;
  out.reserve(16384);

  // Every row below is exactly `width` cells. The three helpers are the only
  // places a row is assembled, so the arithmetic lives in one place each.
  auto rule = [&](const char* left, const char* right) {
    out += edge_color;
    out += left;
    out += repeat("\xe2\x95\x90", static_cast<std::size_t>(width - 2));  // ═
    out += right;
    out += kReset;
    out += "\x1b[K\n";
  };

  auto section = [&](const std::string& name) {
    out += edge_color;
    out += "\xe2\x95\xa0\xe2\x95\x90 ";  // ╠═
    out += kReset;
    out += kAccent + name + kReset;
    out += edge_color;
    out += ' ';
    const int used = static_cast<int>(cells(name)) + 5;  // ╠ ═ space name space
    out += repeat("\xe2\x95\x90", static_cast<std::size_t>(std::max(0, width - used)));
    out += "\xe2\x95\xa3";  // ╣
    out += kReset;
    out += "\x1b[K\n";
  };

  auto center = [&](const std::string& text) {
    const int used = static_cast<int>(cells(text));
    const int left = std::max(0, (inner - used) / 2 + 1);
    const int right = std::max(0, inner + 2 - left - used);
    out += edge_color; out += "\xe2\x95\x91"; out += kReset;   // ║
    out += std::string(static_cast<std::size_t>(left), ' ');
    out += text;
    out += std::string(static_cast<std::size_t>(right), ' ');
    out += edge_color; out += "\xe2\x95\x91"; out += kReset;
    out += "\x1b[K\n";
  };

  auto line = [&](const std::string& body) {
    out += edge_color; out += "\xe2\x95\x91"; out += kReset;   // ║
    out += ' ';
    out += padRight(body, static_cast<std::size_t>(inner));
    out += ' ';
    out += edge_color; out += "\xe2\x95\x91"; out += kReset;
    out += "\x1b[K\n";
  };

  // left + a gap + right, the gap absorbing whatever is left of the row. Used
  // for every row with a counter on one side and a state on the other.
  auto split = [&](const std::string& left, const std::string& right) {
    const std::size_t have = cells(left) + cells(right);
    const std::size_t room = static_cast<std::size_t>(inner);
    const std::size_t gap = have < room ? room - have : 1;
    line(left + std::string(gap, ' ') + right);
  };

  // ── banner ─────────────────────────────────────────────────
  rule("\xe2\x95\x94", "\xe2\x95\x97");  // ╔ ╗
  {
    std::string title;
    title += kBorder + "\xe2\x96\x88\xe2\x96\x88" + kReset;  // ██
    title += "  " + kHot + "s h i n i g a m i" + kReset;
    title += "  " + kBorder + "\xe2\x96\x88\xe2\x96\x88" + kReset;
    title += "   " + kGold + "\xe6\xad\xbb\xe7\xa5\x9e" + kReset;  // 死神
    center(title);
  }
  {
    std::string subtitle;
    subtitle += kDim + "irp_mj_device_control fuzzer" + kReset;
    subtitle += kDim + "  \xc2\xb7  " + kReset;
    subtitle += kDim + "unicorn x86-64" + kReset;
    subtitle += kDim + "  \xc2\xb7  " + kReset;
    subtitle += kDim + "one engine per execution" + kReset;
    center(subtitle);
  }

  // ── target ─────────────────────────────────────────────────
  section("target");
  {
    std::string row;
    row += kLabel + "driver " + kReset + kValue + snapshot.driver + kReset;
    row += kDim + "   base " + kReset + kValue + snapshot.base + kReset;
    line(row);

    row.clear();
    row += kLabel + "entry  " + kReset + kValue + snapshot.dispatch + kReset;
    row += kDim + "   image " + kReset + kValue + snapshot.image_size + kReset;
    row += kDim + "   devices " + kReset + kValue + thousands(snapshot.devices) + kReset;
    line(row);

    row.clear();
    row += kLabel + "codes  " + kReset + kAccent + thousands(snapshot.codes) + kReset;
    row += kDim + " of " + kReset + kValue + thousands(snapshot.ioctls) + kReset;
    row += kDim + " distinguished" + kReset;
    row += kDim + "   seeds " + kReset + kValue + thousands(snapshot.seeds) + kReset;
    line(row);
  }

  // ── throughput ─────────────────────────────────────────────
  section("throughput");
  {
    const std::size_t spark_width =
        static_cast<std::size_t>(std::clamp(inner - 58, 8, 56));
    std::string row;
    row += kLabel + "runs " + kReset + kAccent + thousands(snapshot.executions) + kReset;
    row += kDim + "/" + thousands(snapshot.target) + kReset;
    row += "  " + sparkline(rates_, spark_width);
    row += "  " + kGood + padLeft(thousands(static_cast<std::uint64_t>(snapshot.rate)), 6) +
           kReset + kLabel + "/s" + kReset;
    line(row);
  }
  {
    const double ratio =
        snapshot.target == 0
            ? 0.0
            : std::clamp(static_cast<double>(snapshot.executions) /
                             static_cast<double>(snapshot.target),
                         0.0, 1.0);
    const std::size_t bar_width = static_cast<std::size_t>(std::clamp(inner - 32, 10, 110));
    const std::size_t filled = static_cast<std::size_t>(ratio * static_cast<double>(bar_width));

    std::string row;
    // The filled section fades from the border colour at the tail to bright red
    // at the head, so the bar reads as leading edge rather than as a quantity.
    row += kBorder;
    for (std::size_t i = 0; i < bar_width; ++i) {
      if (i >= filled) {
        row += "\xe2\x96\x91";  // ░
        continue;
      }
      const double position = static_cast<double>(i) / static_cast<double>(bar_width);
      row += position > 0.85 ? kHot : position > 0.5 ? kAccent : kBorder;
      row += "\xe2\x96\x88";  // █
      row += kBorder;
    }
    row += kReset;
    row += "  " + kValue + padLeft(std::to_string(static_cast<int>(ratio * 100.0)) + "%", 4) +
           kReset;
    row += "  " + kLabel + clock(snapshot.elapsed) + kReset;

    // Phase sits at the right edge of the progress row: it is the state the
    // whole row belongs to.
    std::string phase;
    const bool spinning = snapshot.phase == "distinguish" || snapshot.phase == "seed";
    phase += spinning ? spinner(snapshot.elapsed) + " " : kGood + "\xe2\x97\x8f " + kReset;
    phase += kLabel + snapshot.phase + kReset;
    if (spinning && snapshot.phase_total > 0) {
      phase += kDim + " " + kReset + kValue + thousands(snapshot.phase_done) + kReset;
      phase += kDim + "/" + thousands(snapshot.phase_total) + kReset;
    }
    split(row, phase);
  }
  {
    std::string row;
    row += kLabel + "edges " + kReset + kAccent + thousands(snapshot.edges) + kReset;
    row += kDim + "   corpus " + kReset + kValue + thousands(snapshot.corpus) + kReset;
    row += kDim + "   stalls " + kReset +
           (snapshot.stalls == 0 ? kValue + "0" : kGold + thousands(snapshot.stalls)) + kReset;
    row += kDim + "   crashes " + kReset +
           (snapshot.crashes.empty() ? kValue + "0" : kHot + thousands(snapshot.crashes.size())) +
           kReset;
    line(row);
  }

  // ── coverage ───────────────────────────────────────────────
  section("coverage");
  {
    const std::size_t bar_width = static_cast<std::size_t>(std::clamp(inner - 6, 8, 220));
    std::string row;
    row += kLabel + "heat " + kReset;
    row += heatStrip(snapshot.heat, bar_width);
    line(row);

    // Ruler: one cell per distinguished code.
    const std::size_t ruler_width = static_cast<std::size_t>(std::clamp(inner - 30, 8, 128));
    std::size_t touched = 0;
    std::size_t productive = 0;
    for (std::uint8_t state : snapshot.code_hits) {
      if (state >= 1) ++touched;
      if (state >= 2) ++productive;
    }
    row.clear();
    row += kLabel + "codes " + kReset;
    row += codeRuler(snapshot.code_hits, ruler_width);
    std::string tally;
    tally += kAccent + thousands(touched) + kReset;
    tally += kDim + " hit " + kReset;
    tally += kHot + thousands(productive) + kReset;
    tally += kDim + " new" + kReset;
    split(row, tally);
  }

  // ── crashes ────────────────────────────────────────────────
  section("crashes");
  {
    // Fixed at three rows. A feed that grows pushes the live panel off the
    // bottom, and the newest finding is what the eye is looking for.
    constexpr std::size_t kCrashRows = 3;
    const std::size_t total = snapshot.crashes.size();
    const std::size_t first = total > kCrashRows ? total - kCrashRows : 0;

    // Column budget. The signature never drops below twenty cells and the
    // access description takes whatever is left, because it is the one field
    // whose meaning survives truncation least.
    const std::size_t room = static_cast<std::size_t>(inner) - 2;
    std::size_t signature_width = std::clamp<std::size_t>(room * 30 / 100, 20, 34);
    const std::size_t ioctl_width = 12;
    const std::size_t size_width = 6;
    const std::size_t access_width =
        room > signature_width + ioctl_width + size_width
            ? room - signature_width - ioctl_width - size_width
            : 12;

    for (std::size_t i = 0; i < kCrashRows; ++i) {
      const std::size_t index = first + i;
      if (index >= total) {
        // One line saying the block is empty. Repeating it three times is
        // noise; the rest of the block stays blank so the frame keeps its
        // fixed height.
        if (i == 0) line(kDim + "  \xc2\xb7  nothing yet" + kReset);
        else line("");
        continue;
      }
      const CrashLine& crash = snapshot.crashes[index];
      std::string row;
      row += kHot + "\xe2\x96\xb8 " + kReset;
      row += padRight(kHot + crash.signature + kReset, signature_width);
      row += padRight(kDim + crash.access + kReset, access_width);
      row += padRight(kAccent + crash.ioctl + kReset, ioctl_width);
      row += padLeft(kValue + std::to_string(crash.input_size) + "b" + kReset, size_width);
      line(row);
    }
  }

  // ── live feed ──────────────────────────────────────────────
  section("live");
  {
    // Height minus what is already spent: 5 section rules, banner 2, target 3,
    // throughput 3, coverage 2, crashes 3, this header 1, footer 1, bottom 1.
    const int reserved = 21;
    const int rows = std::max(1, height - reserved);
    const std::size_t total = snapshot.events.size();
    const std::size_t visible =
        std::min<std::size_t>(total, static_cast<std::size_t>(rows));
    const std::size_t first = total - visible;
    // The newest line goes on the last row of the panel, directly above the
    // footer, so the eye learns one place to look. Padding at the bottom would
    // put the newest event in the middle of a screen half full of nothing.
    for (int blank = 0; blank < rows - static_cast<int>(visible); ++blank) line("");
    for (std::size_t i = 0; i < visible; ++i) {
      const std::string& text = snapshot.events[first + i];
      // The first character is the event kind, set by the caller: '+' new
      // edges, '!' a finding, 's' a seed. Everything else is neutral.
      const char kind = text.empty() ? ' ' : text[0];
      const std::string& colour = kind == '+' ? kGood
                                  : kind == '!' ? kHot
                                  : kind == 's' ? kAccent
                                                : kValue;
      line(colour + text + kReset);
    }
  }

  // ── footer ─────────────────────────────────────────────────
  {
    // The pulse is derived from elapsed time rather than a frame counter so the
    // preview draws the same frame for the same synthetic snapshot.
    const bool lit = static_cast<int>(snapshot.elapsed * 2.0) % 2 == 0;
    std::string row;
    row += lit ? kHot + "\xe2\x97\x8f " + kReset : kBorder + "\xe2\x97\x8b " + kReset;
    row += kLabel + "seed " + kReset + kValue + std::to_string(snapshot.seed) + kReset;
    row += kDim + "   out " + kReset + kValue + snapshot.out + kReset;
    row += kDim + "   thread 1 " + kReset + kDim + "  determinism over throughput" + kReset;
    line(row);
  }
  rule("\xe2\x95\x9a", "\xe2\x95\x9d");  // ╚ ╝

  return out;
}
