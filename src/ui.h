// ─────────────────────────────────────────────────────────────
// shinigami — live dashboard
//
// A fuzzer that prints a line every two thousand executions is a fuzzer you
// stop watching. This draws the campaign as it runs: counters, a coverage
// sparkline, a heat row across the edge bitmap, a ruler of the codes the driver
// actually answers, and the crash feed.
//
// Everything is ANSI, written to the alternate screen buffer, and restored by
// the destructor even when the process is killed at a keyboard. When stdout is
// not a terminal — CI, a pipe, a redirect — the dashboard stays out of the way
// and the caller keeps printing plain lines.
// ─────────────────────────────────────────────────────────────
#pragma once

#include <cstdint>
#include <deque>
#include <string>
#include <vector>

// One row of the crash feed. The frame formats these into columns; keeping the
// fields apart is what lets a long driver name truncate without taking the
// signature with it.
struct CrashLine {
  std::string signature;  // memory-fault@0x1A20:2
  std::string access;     // write 4b @ 0x0
  std::string ioctl;      // 0x00222004
  std::size_t input_size{0};
  bool reproducible{false};
};

struct Snapshot {
  std::string driver;
  std::string base;
  std::string dispatch;
  std::string image_size;
  std::uint64_t devices{0};

  std::uint64_t executions{0};
  std::uint64_t target{0};
  std::uint64_t edges{0};
  std::uint64_t corpus{0};
  std::uint64_t seeds{0};
  std::uint64_t ioctls{0};   // harvested candidates
  std::uint64_t codes{0};    // distinguished, the set the mutator draws from
  std::uint64_t stalls{0};

  // The campaign runs in phases and two of them are long. Naming the phase is
  // the difference between "frozen" and "distinguishing code 51 of 63".
  std::string phase;
  std::uint64_t phase_done{0};
  std::uint64_t phase_total{0};

  double rate{0};      // executions per second, smoothed
  double elapsed{0};   // seconds
  std::uint64_t seed{0};
  std::string out;

  // Coverage density per bucket, 0..255, sampled from the edge bitmap. The
  // counters say how many edges were found; this says where in the image they
  // are, which is the difference between watching a number and watching a
  // fuzzer.
  std::vector<std::uint8_t> heat;

  // One entry per distinguished code: 0 never executed, 1 executed, 2 executed
  // and reached an edge nothing else had. That three-way split is the only
  // honest answer to "is this campaign actually touching the driver".
  std::vector<std::uint8_t> code_hits;

  std::vector<std::string> events;    // newest last
  std::vector<CrashLine> crashes;     // newest last
};

class Dashboard {
 public:
  Dashboard() = default;
  ~Dashboard();

  Dashboard(const Dashboard&) = delete;
  Dashboard& operator=(const Dashboard&) = delete;

  bool open();
  void close();
  bool active() const { return active_; }

  void draw(const Snapshot& snapshot, bool force);

  // Fills the rate history with a deterministic shape so --ui-preview can draw
  // a sparkline. A live campaign fills this itself; the preview has no history
  // to draw from, and an empty trace reads as a stalled tool.
  void seedPreviewRates(double rate);

  // Renders one frame to a string. Public so --ui-preview can show the layout
  // over a pipe, where draw() deliberately does nothing.
  std::string compose(const Snapshot& snapshot, int width, int height) const;

  static bool terminalAvailable();

 private:
  bool active_{false};
  bool cursor_hidden_{false};
  int width_{118};
  int height_{40};
  std::uint64_t last_draw_ms_{0};
  std::size_t last_crash_count_{0};
  std::uint64_t flash_until_ms_{0};
  std::deque<double> rates_;
};
