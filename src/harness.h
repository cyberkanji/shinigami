// ─────────────────────────────────────────────────────────────
// shinigami — the execution harness
//
// Maps one driver image into a fresh emulated x86-64 kernel address space,
// runs DriverEntry against a synthetic DRIVER_OBJECT, then calls the driver's
// IRP_MJ_DEVICE_CONTROL handler with an IRP built from a FuzzInput.
//
// A fresh address space per execution is deliberate. Unicorn has no cheap
// snapshot-and-restore for memory, and a fuzzer that reuses state cannot tell
// a crash caused by the input from a crash caused by the previous run. uc_open
// plus four uc_mem_map calls costs well under a millisecond of emulation
// budget, which is cheap enough to pay a hundred thousand times.
// ─────────────────────────────────────────────────────────────
#pragma once

#include <unicorn/unicorn.h>

#include <cstdint>
#include <string>
#include <vector>

#include "input.h"
#include "pe.h"

// x64 kernel layouts, in one block. Every offset below was confirmed against
// a disassembled Microsoft driver rather than recalled; a wrong field in the
// middle of a handler produces a plausible-looking crash that is not real.
//
//   _DRIVER_OBJECT    +0x08 DeviceObject, +0x38 DriverName,
//                     +0x68 DriverUnload, +0x70 MajorFunction[28]
//   _DEVICE_OBJECT    +0x08 DriverObject, +0x10 NextDevice, +0x30 Flags,
//                     +0x40 DeviceExtension, +0x48 DeviceType, +0x4C StackSize
//   _IRP              +0x08 MdlAddress, +0x18 AssociatedIrp.SystemBuffer,
//                     +0x30 IoStatus, +0x40 RequestorMode, +0x70 UserBuffer,
//                     +0xB8 CurrentStackLocation   (sizeof 0xC0)
//   _IO_STACK_LOCATION +0x08 Parameters (0x20 bytes), +0x28 DeviceObject,
//                     +0x30 FileObject                  (sizeof 0x48)
//   Parameters.DeviceIoControl at +0x08:
//                     +0x00 OutputBufferLength, +0x08 InputBufferLength,
//                     +0x10 IoControlCode,      +0x18 Type3InputBuffer
namespace kobj {
constexpr std::uint64_t kDriverDeviceObject = 0x08;
constexpr std::uint64_t kDriverName = 0x38;
constexpr std::uint64_t kDriverMajorFunction = 0x70;

constexpr std::uint64_t kDeviceDriverObject = 0x08;
constexpr std::uint64_t kDeviceNextDevice = 0x10;
constexpr std::uint64_t kDeviceFlags = 0x30;
constexpr std::uint64_t kDeviceExtension = 0x40;
constexpr std::uint64_t kDeviceType = 0x48;
constexpr std::uint64_t kDeviceStackSize = 0x4C;

constexpr std::uint64_t kIrpMdlAddress = 0x08;
constexpr std::uint64_t kIrpSystemBuffer = 0x18;
constexpr std::uint64_t kIrpIoStatus = 0x30;
constexpr std::uint64_t kIrpRequestorMode = 0x40;
constexpr std::uint64_t kIrpUserBuffer = 0x70;
constexpr std::uint64_t kIrpCurrentStackLocation = 0xB8;
constexpr std::uint64_t kIrpHeaderSize = 0xC0;

constexpr std::uint64_t kStackDeviceObject = 0x28;
constexpr std::uint64_t kStackFileObject = 0x30;

constexpr std::uint64_t kIoctlOutputLength = 0x00;
constexpr std::uint64_t kIoctlInputLength = 0x08;
constexpr std::uint64_t kIoctlCode = 0x10;
constexpr std::uint64_t kIoctlType3Buffer = 0x18;

constexpr std::uint32_t kMajorDeviceControl = 14;
}  // namespace kobj

// Where the harness parks the caller-owned copy of the request inside the
// emulated user-mode arena. The mutator needs these so it can inject pointers
// that actually resolve -- a driver only reaches the interesting code after it
// has successfully followed one.
namespace arena {
constexpr std::uint64_t kUserBase = 0x0000000000100000ull;
constexpr std::uint64_t kUserSize = 0x00100000ull;  // 1 MiB
constexpr std::uint64_t kUserBuffer = kUserBase + 0x1000;
}  // namespace arena

class Harness {
 public:
  enum class Outcome {
    Returned,         // the dispatch handler returned normally
    Fault,            // unmapped or write-protected access inside the driver
    ProbeViolation,   // ProbeForRead/ProbeForWrite rejected the buffer and the
                      // driver handled it -- correct behaviour, not a crash
    BadInstruction,   // the decoder gave up; almost always a jump into data
    Stalled,          // instruction or wall-clock budget exhausted
    NotDispatched,    // MajorFunction[IRP_MJ_DEVICE_CONTROL] was never set
    EntryFailed,      // DriverEntry itself crashed or never returned
    SetupError,
    HarnessFault,     // the exception fired in *this* process, not in the guest
  };

  struct Options {
    std::uint64_t base{0};                 // 0 = the image's preferred base
    std::uint64_t stack_size{1u << 20};
    std::uint64_t pool_size{16u << 20};    // guard-paged, ~1 page per block
    std::uint64_t max_instructions{300'000};
    std::uint64_t timeout_ms{100};
    bool user_requestor{true};             // RequestorMode = UserMode
    bool count_entry_coverage{false};      // include DriverEntry in the bitmap
    bool verbose{false};
  };

  struct Run {
    Outcome outcome{Outcome::SetupError};
    std::string detail;

    std::uint32_t status{0};         // IoStatus.Status after the handler ran
    std::uint32_t information{0};    // IoStatus.Information
    std::uint64_t fault_address{0};
    std::uint64_t fault_rva{0};      // rva of the *instruction* that faulted
    std::uint32_t fault_size{0};
    std::uint8_t fault_access{0};    // 1 read, 2 write, 3 execute
    std::uint64_t instructions{0};

    bool crashed() const {
      return outcome == Outcome::Fault || outcome == Outcome::BadInstruction;
    }
    // Two faults that differ only in the exact pointer they hit are the same
    // bug reached through the same instruction, so the signature deliberately
    // drops the address and keeps the site.
    std::string signature() const;
  };

  Harness(const PeImage& image, const Options& options);
  Harness(const Harness&) = delete;
  Harness& operator=(const Harness&) = delete;

  bool prepare(std::string& error);

  Run execute(const FuzzInput& input);

  // The unguarded body of execute(). Only execute() calls it, through a
  // function pointer, so the structured-exception shim around it cannot inline
  // it and trip C2712. Everything a normal caller wants is on execute().
  Run executeInner(const FuzzInput& input);

  // AFL-style edge bitmap for the last execute(). One byte per edge so the
  // caller can tell "never seen" from "seen a lot"; values saturate at 255.
  static constexpr std::size_t kBitmapSize = 1u << 16;
  const std::uint8_t* bitmap() const { return bitmap_; }
  // Writable view for the coverage callback, which lives outside the class.
  std::uint8_t* mutableBitmap() { return bitmap_; }

  std::uint64_t imageBase() const { return image_base_; }
  std::uint64_t imageSize() const { return image_size_; }
  std::uint64_t dispatchAddress() const { return dispatch_; }
  std::uint64_t entryAddress() const { return entry_; }
  const PeImage& image() const { return image_; }

  // Imports that were actually reached, in call order, for the last run.
  const std::vector<std::string>& callLog() const { return call_log_; }
  const std::vector<std::string>& warnings() const { return warnings_; }

  // Every DeviceType the driver passed to IoCreateDevice in the last run. The
  // IOCTL harvester uses this to keep only codes whose device field matches the
  // device the driver actually created.
  const std::vector<std::uint32_t>& deviceTypes() const { return device_types_; }

  static const char* outcomeName(Outcome outcome);

  // One engine, one address space, one execution. Public because the Unicorn
  // callbacks are free functions and need the type; it is not part of the
  // interface anyone else should call.
  struct Machine;

 private:
  PeImage image_;
  Options options_;

  std::vector<std::uint8_t> relocated_;  // sections placed, relocs applied, IAT patched
  std::vector<std::string> stub_names_;
  std::vector<std::uint64_t> stub_addresses_;

  std::uint64_t image_base_{0};
  std::uint64_t image_size_{0};
  std::uint64_t stub_base_{0};
  std::uint64_t stub_size_{0};
  std::uint64_t done_stub_{0};
  std::uint64_t entry_{0};
  std::uint64_t image_entry_{0};
  std::uint64_t dispatch_{0};

  std::uint8_t bitmap_[kBitmapSize]{};
  std::vector<std::string> call_log_;
  std::vector<std::string> warnings_;
  std::vector<std::uint32_t> device_types_;
  bool prepared_{false};
  bool shifted_{false};
};
