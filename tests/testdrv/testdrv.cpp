// A user-mode DLL that presents the same surface shinigami fuzzes on a real
// driver: a DriverEntry that installs an IRP_MJ_DEVICE_CONTROL handler, and a
// handler that reads Parameters.DeviceIoControl out of the IRP stack location
// exactly the way a WDM driver does.
//
// It exists so the crash path can be exercised against a target whose bugs are
// known: one code writes into the output buffer, one trusts a length taken from
// the request, one calls a function pointer taken from the request. A campaign
// against it must find both crash classes, reproduce them, minimise them, and
// write the repro files.
//
// It is not a driver and Windows cannot load it. The harness maps it at its
// preferred base and calls the export, which is all a driver has to be for this.
//
//   cl /nologo /LD /O2 /GS- /EHsc /D_CRT_SECURE_NO_WARNINGS testdrv.cpp
//
#include <cstdint>

namespace {

// x64 object layout. The two ULONG lengths are POINTER_ALIGNMENT in wdm.h,
// which is why they sit eight bytes apart instead of four; beep.sys reads them
// at these offsets and so does everything else Microsoft ships.
constexpr std::uint64_t kDriverMajorFunction = 0x70;
constexpr std::uint8_t kMajorDeviceControl = 14;

constexpr std::uint64_t kIrpSystemBuffer = 0x18;
constexpr std::uint64_t kIrpIoStatus = 0x30;
constexpr std::uint64_t kIrpInformation = 0x38;
constexpr std::uint64_t kIrpCurrentStack = 0xB8;

constexpr std::uint64_t kStackOutputLength = 0x08;
constexpr std::uint64_t kStackInputLength = 0x10;
constexpr std::uint64_t kStackCode = 0x18;

constexpr std::uint32_t kStatusSuccess = 0x00000000;
constexpr std::uint32_t kStatusInvalidDeviceRequest = 0xC0000010;
constexpr std::uint32_t kStatusInvalidParameter = 0xC000000D;
constexpr std::uint32_t kStatusBufferTooSmall = 0xC0000023;

constexpr std::uint32_t kIoctlPoke = 0x0022A004;       // writes one byte out
constexpr std::uint32_t kIoctlLengthCopy = 0x0022A008;  // trusts a length
constexpr std::uint32_t kIoctlCallBack = 0x0022A00C;    // trusts a pointer

template <typename T>
T load(const std::uint8_t* base, std::uint64_t offset) {
  return *reinterpret_cast<const T*>(base + offset);
}

template <typename T>
void store(std::uint8_t* base, std::uint64_t offset, T value) {
  *reinterpret_cast<T*>(base + offset) = value;
}

std::int32_t complete(std::uint8_t* irp, std::uint32_t status, std::uint64_t information) {
  store<std::uint32_t>(irp, kIrpIoStatus, status);
  store<std::uint64_t>(irp, kIrpInformation, information);
  return static_cast<std::int32_t>(status);
}

}  // namespace

extern "C" std::int32_t DeviceControl(void* device_object, void* irp_pointer) {
  auto* irp = static_cast<std::uint8_t*>(irp_pointer);
  auto* stack = load<std::uint8_t*>(irp, kIrpCurrentStack);
  const std::uint32_t code = load<std::uint32_t>(stack, kStackCode);
  const std::uint32_t output_length = load<std::uint32_t>(stack, kStackOutputLength);
  const std::uint32_t input_length = load<std::uint32_t>(stack, kStackInputLength);
  auto* system = load<std::uint8_t*>(irp, kIrpSystemBuffer);

  switch (code) {
    case kIoctlPoke:
      if (output_length < 1) return complete(irp, kStatusBufferTooSmall, 0);
      if (system == nullptr) return complete(irp, kStatusInvalidParameter, 0);
      system[0] = static_cast<std::uint8_t>(input_length & 0xFF);
      return complete(irp, kStatusSuccess, 1);

    case kIoctlLengthCopy: {
      // The bug: the length comes from the request and is never compared with
      // the buffer it describes. Four bytes of input reach it.
      if (input_length < 4) return complete(irp, kStatusInvalidParameter, 0);
      const std::uint32_t length = load<std::uint32_t>(system, 0);
      auto* destination = reinterpret_cast<std::uint8_t*>(0x0000000050000000ull);
      for (std::uint32_t index = 0; index < length; ++index) destination[index] = 0x41;
      return complete(irp, kStatusSuccess, length);
    }

    case kIoctlCallBack: {
      // The bug: a function pointer the caller supplies, called without a
      // check. No kernel driver does this on purpose, which is the point -- it
      // is the shape a real wild jump takes after a crafted structure.
      if (input_length < 8) return complete(irp, kStatusInvalidParameter, 0);
      const std::uint64_t target = load<std::uint64_t>(system, 0);
      auto routine = reinterpret_cast<std::int32_t (*)(void*, void*)>(
          static_cast<std::uintptr_t>(target));
      return routine(device_object, irp_pointer);
    }

    default:
      return complete(irp, kStatusInvalidDeviceRequest, 0);
  }
}

extern "C" __declspec(dllexport) std::int32_t DriverEntry(void* driver_object, void*) {
  auto* major = reinterpret_cast<void**>(
      static_cast<std::uint8_t*>(driver_object) + kDriverMajorFunction);
  major[kMajorDeviceControl] = reinterpret_cast<void*>(&DeviceControl);
  return 0;
}
