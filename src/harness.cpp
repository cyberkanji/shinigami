#include "harness.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <unordered_map>

namespace {

constexpr std::uint64_t kPage = 0x1000;

// Address space plan. Nothing here overlaps a driver image base (0x140000000
// for a stock MSVC link, 0x1_4000_0000 for some WDK configurations) or the
// ranges the image itself can reach.
constexpr std::uint64_t kStackBase = 0x0000700000000000ull;
constexpr std::uint64_t kPoolBase = 0x0000600000000000ull;

constexpr std::uint64_t kDriverObjectSize = 0x200;
constexpr std::uint64_t kDeviceObjectSize = 0x100;
constexpr std::uint64_t kFileObjectSize = 0x100;
constexpr std::uint64_t kIrpSize = 0x300;
constexpr std::uint64_t kMdlSize = 0x30;

// MDL flags a subsystem would have set on a locked, mapped descriptor.
constexpr std::uint16_t kMdlMappedToSystemVa = 0x0004;
constexpr std::uint16_t kMdlPagesLocked = 0x0008;

// A length the driver asks us to copy that no real request could carry. Past
// this the honest answer is "this faults", not "this allocates 4 GB".
constexpr std::uint64_t kMaxTransfer = 1u << 20;

// Ceiling on the recorded import calls for one execution. The log is a
// diagnostic, not a trace: the path into a stall is in the first few thousand.
constexpr std::size_t kCallLogLimit = 4096;

// DriverEntry is a fixed cost. A network stack initialises an order of magnitude
// more code than one control request executes, so sizing the entry budget like
// the per-request budget reports half of Windows as "entry failed" when what it
// really did was run out of instructions in the middle of a legitimate init.
constexpr std::uint64_t kEntryInstructionFactor = 32;
constexpr std::uint64_t kEntryTimeoutFactor = 8;

std::uint64_t alignUp(std::uint64_t value, std::uint64_t alignment) {
  return (value + alignment - 1) & ~(alignment - 1);
}

bool ntSuccess(std::uint64_t status) { return static_cast<std::int64_t>(status) >= 0; }

}  // namespace

// ─────────────────────────────────────────────────────────────
// Machine — one engine, one address space, one execution
// ─────────────────────────────────────────────────────────────
struct Harness::Machine {
  uc_engine* engine{nullptr};
  Harness* owner{nullptr};

  std::uint64_t pool_cursor{0};
  std::uint64_t pool_limit{0};
  std::uint64_t driver_object{0};
  std::uint64_t device_object{0};
  std::uint64_t file_object{0};
  std::uint64_t registry_path{0};
  std::uint64_t user_buffer{0};

  bool counting{false};
  std::uint32_t prev_block{0};
  std::uint64_t executed{0};

  // Start of the last basic block that ran inside the image. A fetch fault
  // reports RIP at the *target*, which for a wild jump is an address outside
  // the image, so this is the only record of where the jump came from.
  std::uint64_t last_block{0};

  // Allocator polarity for this run. Derived from the input fingerprint, so a
  // saved input always produces the address layout it produced the first time.
  // Overflow bugs want right-aligned blocks (the tail sits against the guard);
  // underflow bugs want left-aligned. Half the runs of each input get each.
  bool right_align{false};

  bool fault_seen{false};
  std::uint64_t fault_address{0};
  std::uint64_t fault_rva{0};
  std::uint32_t fault_size{0};
  std::uint8_t fault_access{0};

  bool probe_failed{false};
  std::uint64_t probe_address{0};

  ~Machine() {
    if (engine) {
      uc_close(engine);
      engine = nullptr;
    }
  }

  bool map(std::uint64_t address, std::uint64_t size) {
    return uc_mem_map(engine, address, alignUp(size, kPage), UC_PROT_ALL) == UC_ERR_OK;
  }

  bool write(std::uint64_t address, const void* data, std::size_t size) {
    if (size == 0) return true;
    return uc_mem_write(engine, address, data, size) == UC_ERR_OK;
  }

  bool read(std::uint64_t address, void* data, std::size_t size) {
    if (size == 0) return true;
    return uc_mem_read(engine, address, data, size) == UC_ERR_OK;
  }

  std::uint64_t readU64(std::uint64_t address) {
    std::uint64_t value = 0;
    read(address, &value, sizeof(value));
    return value;
  }

  void writeU64(std::uint64_t address, std::uint64_t value) {
    write(address, &value, sizeof(value));
  }

  std::uint64_t reg(int id) {
    std::uint64_t value = 0;
    uc_reg_read(engine, id, &value);
    return value;
  }

  void setReg(int id, std::uint64_t value) { uc_reg_write(engine, id, &value); }

  // Every pool block gets its own page and a hole behind it. The hole is never
  // mapped, so a write one byte past the end lands on an unmapped page and the
  // memory hook fires. Sharing one big heap would let overflows silently trash
  // the next allocation, which is exactly the bug class worth finding.
  std::uint64_t allocate(std::uint64_t size) {
    if (size == 0) size = 1;
    // A driver can ask for any size it likes, including one whose page-rounded
    // length overflows. Clamping here costs nothing and removes an arithmetic
    // path where `span` wraps to zero and the block is mapped with no storage.
    if (size > pool_limit - pool_cursor) return 0;
    const std::uint64_t slot = alignUp(size, 16);
    const std::uint64_t span = alignUp(size, kPage);
    if (span == 0 || pool_cursor + span > pool_limit) return 0;

    const std::uint64_t start = pool_cursor;
    if (uc_mem_map(engine, start, span, UC_PROT_ALL) != UC_ERR_OK) return 0;
    pool_cursor += span + kPage;  // the skipped page is the guard: never mapped

    return right_align ? start + span - slot : start;
  }

  // ── fault and probe reporting ────────────────────────────
  void noteFault(std::uint8_t access, std::uint64_t address, std::uint32_t size,
                 std::uint64_t instruction) {
    if (fault_seen) return;
    fault_seen = true;
    fault_access = access;
    fault_address = address;
    fault_size = size;

    // A fetch fault leaves RIP at the unmapped target, so `instruction` is not
    // an instruction that exists. A stub fault reports the return address it
    // read off the stack, which is only valid when something actually called.
    // In both cases the truth is the last block inside the image: that is the
    // site a fix would change, and it is what dedupes. Attributing a wild jump
    // to its target made one bad function pointer look like 587 crashes.
    const bool inside = instruction >= owner->image_base_ &&
                        instruction < owner->image_base_ + owner->image_size_;
    if (!inside) instruction = last_block;
    fault_rva = instruction >= owner->image_base_ ? instruction - owner->image_base_ : 0;
  }

  // A stub that was handed an unusable pointer faults the same way an
  // instruction would, but RIP is inside the stub page. The caller is the
  // return address sitting on top of the stack, because the stub is only ever
  // reached by a `call` from driver code.
  std::uint64_t stubCaller() { return readU64(reg(UC_X86_REG_RSP)); }

  void noteStubFault(std::uint8_t access, std::uint64_t address, std::uint32_t size) {
    noteFault(access, address, size, stubCaller());
    uc_emu_stop(engine);
  }

  bool popReturn() {
    const std::uint64_t rsp = reg(UC_X86_REG_RSP);
    std::uint64_t target = 0;
    if (!read(rsp, &target, sizeof(target))) {
      uc_emu_stop(engine);
      return false;
    }
    setReg(UC_X86_REG_RSP, rsp + 8);
    setReg(UC_X86_REG_RIP, target);
    return true;
  }

  bool setup(std::string& error);
  bool runEntry(std::uint64_t entry, std::uint32_t& status);
  void handleStub(std::uint64_t address);
  void writeUnicodeString(std::uint64_t address, const std::string& text);
  std::string readAnsi(std::uint64_t address, std::size_t limit = 256);
};

namespace {

void blockHook(uc_engine*, std::uint64_t address, std::uint32_t, void* user) {
  auto* machine = static_cast<Harness::Machine*>(user);
  machine->last_block = address;
  if (!machine->counting) return;
  const std::uint64_t rva = address - machine->owner->imageBase();
  const std::uint32_t current = static_cast<std::uint32_t>(rva >> 4);
  const std::uint32_t index =
      (current ^ machine->prev_block) & (Harness::kBitmapSize - 1);
  machine->prev_block = current >> 1;
  std::uint8_t* slot = machine->owner->mutableBitmap() + index;
  if (*slot != 255) ++*slot;
}

void codeHook(uc_engine*, std::uint64_t address, std::uint32_t, void* user) {
  static_cast<Harness::Machine*>(user)->handleStub(address);
}

void memoryHook(uc_engine* engine, uc_mem_type type, std::uint64_t address, int size,
                std::int64_t, void* user) {
  auto* machine = static_cast<Harness::Machine*>(user);

  std::uint8_t access = 1;
  switch (type) {
    case UC_MEM_WRITE_UNMAPPED:
    case UC_MEM_WRITE_PROT:
      access = 2;
      break;
    case UC_MEM_FETCH_UNMAPPED:
    case UC_MEM_FETCH_PROT:
      access = 3;
      break;
    default:
      access = 1;
      break;
  }

  // The hook fires before the instruction retires, so RIP is the faulting
  // instruction -- that is the address a bug report needs.
  machine->noteFault(access, address, static_cast<std::uint32_t>(size),
                     machine->reg(UC_X86_REG_RIP));
  uc_emu_stop(engine);
}

}  // namespace

void Harness::Machine::writeUnicodeString(std::uint64_t address, const std::string& text) {
  if (address == 0) return;
  const std::uint64_t buffer = allocate(text.size() * 2 + 2);
  if (buffer == 0) return;

  for (std::size_t i = 0; i < text.size(); ++i) {
    const std::uint16_t unit = static_cast<std::uint8_t>(text[i]);
    write(buffer + i * 2, &unit, sizeof(unit));
  }
  const std::uint16_t terminator = 0;
  write(buffer + text.size() * 2, &terminator, sizeof(terminator));

  const std::uint16_t length = static_cast<std::uint16_t>(text.size() * 2);
  const std::uint16_t maximum = static_cast<std::uint16_t>(length + 2);
  write(address, &length, sizeof(length));
  write(address + 2, &maximum, sizeof(maximum));
  write(address + 8, &buffer, sizeof(buffer));
}

std::string Harness::Machine::readAnsi(std::uint64_t address, std::size_t limit) {
  std::string text;
  for (std::size_t i = 0; i < limit && address != 0; ++i) {
    char c = 0;
    if (!read(address + i, &c, 1) || c == '\0') break;
    text.push_back(c);
  }
  return text;
}

bool Harness::Machine::setup(std::string& error) {
  uc_err status = uc_open(UC_ARCH_X86, UC_MODE_64, &engine);
  if (status != UC_ERR_OK) {
    error = std::string("uc_open failed: ") + uc_strerror(status);
    return false;
  }

  const std::uint64_t stack_span = alignUp(owner->options_.stack_size, kPage);
  const std::uint64_t pool_span = alignUp(owner->options_.pool_size, kPage);

  if (!map(owner->image_base_, owner->image_size_)) {
    error = "cannot map image";
    return false;
  }
  if (!write(owner->image_base_, owner->relocated_.data(), owner->relocated_.size())) {
    error = "cannot write relocated image";
    return false;
  }
  if (!map(owner->stub_base_, owner->stub_size_)) {
    error = "cannot map import stub page";
    return false;
  }
  if (!map(kStackBase, stack_span)) {
    error = "cannot map stack";
    return false;
  }
  if (!map(arena::kUserBase, arena::kUserSize)) {
    error = "cannot map user-mode arena";
    return false;
  }

  pool_cursor = kPoolBase;
  pool_limit = kPoolBase + pool_span;

  uc_hook stub_hook = 0;
  if (uc_hook_add(engine, &stub_hook, UC_HOOK_CODE,
                  reinterpret_cast<void*>(&codeHook), this, owner->stub_base_,
                  owner->stub_base_ + owner->stub_size_ - 1) != UC_ERR_OK) {
    error = "cannot install import stub hook";
    return false;
  }

  uc_hook edge_hook = 0;
  if (uc_hook_add(engine, &edge_hook, UC_HOOK_BLOCK, reinterpret_cast<void*>(&blockHook), this,
                  owner->image_base_,
                  owner->image_base_ + owner->image_size_ - 1) != UC_ERR_OK) {
    error = "cannot install coverage hook";
    return false;
  }

  const int memory_types = UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED |
                           UC_HOOK_MEM_FETCH_UNMAPPED | UC_HOOK_MEM_READ_PROT |
                           UC_HOOK_MEM_WRITE_PROT | UC_HOOK_MEM_FETCH_PROT;
  uc_hook memory_hook = 0;
  if (uc_hook_add(engine, &memory_hook, memory_types, reinterpret_cast<void*>(&memoryHook), this,
                  0, ~0ull) != UC_ERR_OK) {
    error = "cannot install memory hook";
    return false;
  }

  driver_object = allocate(kDriverObjectSize);
  if (driver_object == 0) {
    error = "cannot allocate a synthetic DRIVER_OBJECT";
    return false;
  }

  // DriverObject->DriverName, which drivers echo into DbgPrint and some
  // validate before touching DeviceObject.
  writeUnicodeString(driver_object + kobj::kDriverName, "\\Driver\\shinigami");

  registry_path = allocate(0x40);
  if (registry_path == 0) {
    error = "cannot allocate a registry path";
    return false;
  }
  writeUnicodeString(registry_path,
                     "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\shinigami");

  // FileObject is not optional: a handler that reads
  // IoGetCurrentIrpStackLocation(Irp)->FileObject->Flags would otherwise
  // dereference whatever the I/O manager happens to have left there.
  file_object = allocate(kFileObjectSize);
  if (file_object == 0) {
    error = "cannot allocate a synthetic FILE_OBJECT";
    return false;
  }
  return true;
}

// ─────────────────────────────────────────────────────────────
// Import stubs
// ─────────────────────────────────────────────────────────────
void Harness::Machine::handleStub(std::uint64_t address) {
  if (address == owner->done_stub_) {
    uc_emu_stop(engine);
    return;
  }
  if (address < owner->stub_base_) {
    uc_emu_stop(engine);
    return;
  }
  const std::size_t index = static_cast<std::size_t>((address - owner->stub_base_) / 16);
  if (index >= owner->stub_names_.size()) {
    uc_emu_stop(engine);
    return;
  }

  const std::string& name = owner->stub_names_[index];
  const std::uint64_t rcx = reg(UC_X86_REG_RCX);
  const std::uint64_t rdx = reg(UC_X86_REG_RDX);
  const std::uint64_t r8 = reg(UC_X86_REG_R8);
  const std::uint64_t r9 = reg(UC_X86_REG_R9);

  {
    // A driver can call an import in a loop -- KeStallExecutionProcessor in a
    // retry, or an unmodelled query returning success forever. Uncapped, the log
    // grows one string per call until the process runs out of memory, so the
    // first calls are kept (they describe the path into the stall) and the rest
    // are dropped.
    if (owner->call_log_.size() < kCallLogLimit) {
      std::ostringstream line;
      line << name << "(0x" << std::hex << rcx << ", 0x" << rdx << ")";
      owner->call_log_.push_back(line.str());
    }
  }

  // Stack argument n, given four register-homed parameters. A stub is entered
  // by `call`, so [rsp] is the return address and the first stack parameter
  // follows it at +0x28 (0x28 = return slot + 32 bytes of shadow space).
  auto stackArgument = [&](int n) {
    std::uint64_t value = 0;
    read(reg(UC_X86_REG_RSP) + 0x28 + static_cast<std::uint64_t>(n) * 8, &value, sizeof(value));
    return value;
  };

  std::uint64_t result = 0;

  if (name == "IoGetCurrentIrpStackLocation") {
    // Returns the pointer stored in Irp->Tail.Overlay.CurrentStackLocation,
    // not the address of the field.
    result = readU64(rcx + kobj::kIrpCurrentStackLocation);
  } else if (name == "IoCreateDevice") {
    // IoCreateDevice(DriverObject, DeviceExtensionSize, DeviceName, DeviceType,
    //                DeviceCharacteristics, Exclusive, DeviceObject)
    // A driver touches the extension immediately after a successful create, so
    // the extension has to be a real allocation and the object has to be linked
    // into DriverObject->DeviceObject or the unload path walks a null.
    const std::uint64_t driver = rcx;
    const std::uint64_t extension_size = rdx;
    // The signature is (DriverObject, ExtensionSize, DeviceName, DeviceType,
    // ...), so the type is in r9 and r8 is the name -- reading r8 here records
    // a string pointer as the device type, which then filters every real IOCTL
    // out of the harvest.
    const std::uint32_t device_type = static_cast<std::uint32_t>(r9);
    const std::uint64_t out_pointer = stackArgument(2);
    owner->device_types_.push_back(device_type);

    const std::uint64_t device = allocate(kDeviceObjectSize);
    const std::uint64_t extension = allocate(extension_size == 0 ? 8 : extension_size);

    if (device == 0 || extension == 0) {
      result = 0xC000009Aull;  // STATUS_INSUFFICIENT_RESOURCES
    } else {
      const std::uint16_t type = 3;  // IO_TYPE_DEVICE
      const std::uint16_t size = static_cast<std::uint16_t>(kDeviceObjectSize);
      const std::uint32_t references = 1;
      const std::uint8_t stack_size = 1;

      write(device, &type, sizeof(type));
      write(device + 0x02, &size, sizeof(size));
      write(device + 0x04, &references, sizeof(references));
      write(device + kobj::kDeviceDriverObject, &driver, sizeof(driver));
      write(device + kobj::kDeviceExtension, &extension, sizeof(extension));
      write(device + kobj::kDeviceType, &device_type, sizeof(device_type));
      write(device + kobj::kDeviceStackSize, &stack_size, sizeof(stack_size));

      std::uint64_t previous = 0;
      if (driver != 0 && read(driver + kobj::kDriverDeviceObject, &previous, sizeof(previous))) {
        if (previous != 0) write(device + kobj::kDeviceNextDevice, &previous, sizeof(previous));
        write(driver + kobj::kDriverDeviceObject, &device, sizeof(device));
      }

      device_object = device;
      if (out_pointer != 0) write(out_pointer, &device, sizeof(device));
      result = 0;
    }
  } else if (name == "IoDeleteDevice") {
    // No unlink: the synthetic driver object outlives the call and the whole
    // address space is torn down with it.
    if (rcx != 0) {
      const std::uint64_t zero = 0;
      write(rcx + kobj::kDeviceExtension, &zero, sizeof(zero));
    }
  } else if (name == "ExAllocatePoolWithTag" || name == "ExAllocatePoolWithQuotaTag" ||
             name == "ExAllocatePool2" || name == "ExAllocatePool3") {
    // ExAllocatePool2(Flags, NumberOfBytes, Tag) puts the size in RDX;
    // ExAllocatePoolWithTag(PoolType, NumberOfBytes, Tag) also uses RDX.
    const std::uint64_t size = rdx;
    if (size > (owner->options_.pool_size)) {
      result = 0;  // a real pool refuses to service this
    } else {
      result = allocate(size);
    }
  } else if (name == "ExFreePool" || name == "ExFreePoolWithTag") {
    // Deliberately a no-op: the page stays mapped so a use-after-free does not
    // become a false fault, and the run ends with the address space.
  } else if (name == "IoAllocateIrp") {
    result = allocate(kIrpSize);
  } else if (name == "IoFreeIrp" || name == "IoReleaseRemoveLockEx" ||
             name == "IoReleaseRemoveLockAndWaitEx" || name == "IoAcquireRemoveLockEx") {
    result = 0;
  } else if (name == "RtlInitUnicodeString") {
    const std::uint64_t source = rdx;
    if (source == 0) {
      const std::uint16_t zero = 0;
      write(rcx, &zero, sizeof(zero));
      write(rcx + 2, &zero, sizeof(zero));
      const std::uint64_t null_buffer = 0;
      write(rcx + 8, &null_buffer, sizeof(null_buffer));
    } else {
      std::uint16_t length = 0;
      while (length < 0x800) {
        std::uint16_t unit = 0;
        if (!read(source + length, &unit, sizeof(unit)) || unit == 0) break;
        length += 2;
      }
      const std::uint16_t maximum = static_cast<std::uint16_t>(length + 2);
      write(rcx, &length, sizeof(length));
      write(rcx + 2, &maximum, sizeof(maximum));
      write(rcx + 8, &source, sizeof(source));
    }
  } else if (name == "RtlCopyMemory" || name == "memcpy" || name == "memmove") {
    // A copy the driver asked for with a length or a pointer it did not
    // validate is the bug, not an emulator limitation. Check the whole range
    // before touching it so the fault is attributed to the caller.
    const std::uint64_t destination = rcx;
    const std::uint64_t source = rdx;
    const std::uint64_t length = (name == "RtlCopyMemory") ? r8 : r8;
    if (length > kMaxTransfer) {
      noteStubFault(2, destination, 0xFFFFFFFFu);
      return;
    }
    std::vector<std::uint8_t> buffer(static_cast<std::size_t>(length));
    if (!buffer.empty() && !read(source, buffer.data(), buffer.size())) {
      noteStubFault(1, source, static_cast<std::uint32_t>(length));
      return;
    }
    if (!buffer.empty() && !write(destination, buffer.data(), buffer.size())) {
      noteStubFault(2, destination, static_cast<std::uint32_t>(length));
      return;
    }
    result = destination;
  } else if (name == "RtlZeroMemory" || name == "memset") {
    // RtlZeroMemory(Destination, Length) -- RDX is the length.
    // memset(Destination, Value, Count) -- RDX is the byte, R8 the count.
    const std::uint64_t length = (name == "memset") ? r8 : rdx;
    const std::uint8_t fill = (name == "memset") ? static_cast<std::uint8_t>(rdx & 0xFF) : 0;
    if (length > kMaxTransfer) {
      noteStubFault(2, rcx, 0xFFFFFFFFu);
      return;
    }
    std::vector<std::uint8_t> buffer(static_cast<std::size_t>(length), fill);
    if (!buffer.empty() && !write(rcx, buffer.data(), buffer.size())) {
      noteStubFault(2, rcx, static_cast<std::uint32_t>(length));
      return;
    }
    result = rcx;
  } else if (name == "ProbeForRead" || name == "ProbeForWrite") {
    // The real routine raises STATUS_ACCESS_VIOLATION when the range is not in
    // user space. Raising is not possible here, so the run stops and the
    // outcome is recorded as a rejected probe: correct behaviour, and crucially
    // distinguishable from the driver that never probes at all and faults.
    const std::uint64_t probe_target = rcx;
    const std::uint64_t probe_span = rdx;
    const bool inside =
        probe_target >= arena::kUserBase && probe_span <= arena::kUserSize &&
        probe_target - arena::kUserBase <= arena::kUserSize - probe_span;
    if (!inside) {
      probe_failed = true;
      probe_address = probe_target;
      uc_emu_stop(engine);
      return;
    }
    result = 0;
  } else if (name == "IoAllocateMdl") {
    // IoAllocateMdl(VirtualAddress, Length, SecondaryBuffer, ChargeQuota, Irp)
    const std::uint64_t virtual_address = rcx;
    const std::uint64_t length = rdx;
    const std::uint64_t mdl = allocate(kMdlSize);
    if (mdl != 0) {
      const std::uint16_t mdl_size = static_cast<std::uint16_t>(kMdlSize);
      const std::uint16_t flags = static_cast<std::uint16_t>(kMdlMappedToSystemVa | kMdlPagesLocked);
      const std::uint32_t byte_count = static_cast<std::uint32_t>(std::min<std::uint64_t>(length, 0xFFFFFFFF));
      write(mdl + 0x08, &mdl_size, sizeof(mdl_size));
      write(mdl + 0x0A, &flags, sizeof(flags));
      write(mdl + 0x18, &virtual_address, sizeof(virtual_address));
      write(mdl + 0x20, &virtual_address, sizeof(virtual_address));
      write(mdl + 0x28, &byte_count, sizeof(byte_count));
    }
    result = mdl;
  } else if (name == "MmGetSystemAddressForMdlSafe") {
    // Returns Mdl->MappedSystemVa; the harness always fills that in, so a
    // driver that maps its descriptor gets its own buffer back.
    result = rcx != 0 ? readU64(rcx + 0x18) : 0;
  } else if (name == "MmProbeAndLockPages" || name == "MmUnlockPages" ||
             name == "IoFreeMdl" || name == "MmBuildMdlForNonPagedPool") {
    result = 0;
  } else if (name == "ZwOpenKey" || name == "ZwCreateKey" || name == "ZwOpenKeyEx" ||
             name == "ZwQueryKey" || name == "ZwQueryValueKey" || name == "ZwSetValueKey" ||
             name == "ZwEnumerateKey" || name == "ZwEnumerateValueKey" || name == "ZwDeleteKey" ||
             name == "RtlQueryRegistryValues" || name == "ZwQuerySystemInformation") {
    // DriverEntry reads its configuration out of the registry before it creates
    // anything. The harness has no registry, and a stub that reports success
    // without filling the output buffer hands the driver an uninitialised
    // KEY_VALUE_PARTIAL_INFORMATION or SYSTEM_*_INFORMATION to walk, which is
    // a fault the caller could never have caused. Object-not-found sends the
    // driver down the "first install" path, which uses defaults and still
    // creates the device -- so the IOCTL surface stays reachable.
    result = 0xC0000034ull;  // STATUS_OBJECT_NAME_NOT_FOUND
  } else if (name == "ObReferenceObjectByHandle" || name == "ObReferenceObjectByName" ||
             name == "ObOpenObjectByPointer" || name == "IoGetDeviceObjectPointer" ||
             name == "ZwOpenProcess" || name == "ZwOpenThread") {
    result = 0xC0000008ull;  // STATUS_INVALID_HANDLE
  } else if (name == "RtlQueryFeatureConfiguration") {
    // Windows feature store. Drivers enumerate configurations with it and keep
    // calling while it reports success, so a stub that returns success with an
    // unfilled output buffer turns the enumeration into a loop that never ends
    // (tcpip.sys and afd.sys both stall on it). Not-implemented is the honest
    // answer and the one that ends the loop: the driver falls back to defaults.
    result = 0xC0000002ull;  // STATUS_NOT_IMPLEMENTED
  } else if (name == "IoAttachDeviceToDeviceStack" || name == "IoGetAttachedDeviceReference") {
    result = 0;  // NULL: the filter drivers that check keep going without an attach
  } else if (name == "DbgPrint" || name == "DbgPrintEx") {
    const std::uint64_t format = (name == "DbgPrintEx") ? r8 : rcx;
    const std::string text = readAnsi(format);
    if (!text.empty()) owner->call_log_.push_back("dbgprint: " + text);
    result = 0;
  }

  // Everything not named above returns success with a zero value, which is
  // what a driver most often checks for. It is a lie, but a consistent one:
  // the alternative is stopping at the first import a driver happens to use.
  setReg(UC_X86_REG_RAX, result);
  popReturn();
}

// ─────────────────────────────────────────────────────────────
// Emulation
// ─────────────────────────────────────────────────────────────
bool Harness::Machine::runEntry(std::uint64_t entry, std::uint32_t& status) {
  const std::uint64_t stack_span = alignUp(owner->options_.stack_size, kPage);
  const std::uint64_t rsp = kStackBase + stack_span - 0x100;
  writeU64(rsp, owner->done_stub_);
  setReg(UC_X86_REG_RSP, rsp);
  setReg(UC_X86_REG_RCX, driver_object);
  setReg(UC_X86_REG_RDX, registry_path);

  prev_block = 0;
  last_block = 0;
  const uc_err result =
      uc_emu_start(engine, entry, owner->done_stub_,
                   owner->options_.timeout_ms * 1000 * kEntryTimeoutFactor,
                   owner->options_.max_instructions * kEntryInstructionFactor);
  executed = 0;
  status = static_cast<std::uint32_t>(reg(UC_X86_REG_RAX));

  if (result != UC_ERR_OK && result != UC_ERR_READ_UNMAPPED && result != UC_ERR_WRITE_UNMAPPED &&
      result != UC_ERR_FETCH_UNMAPPED && !fault_seen && !probe_failed) {
    return false;
  }
  return reg(UC_X86_REG_RIP) == owner->done_stub_;
}

// ─────────────────────────────────────────────────────────────
// Public surface
// ─────────────────────────────────────────────────────────────
Harness::Harness(const PeImage& image, const Options& options) : image_(image), options_(options) {}

const char* Harness::outcomeName(Outcome outcome) {
  switch (outcome) {
    case Outcome::Returned: return "returned";
    case Outcome::Fault: return "fault";
    case Outcome::ProbeViolation: return "probe-rejected";
    case Outcome::BadInstruction: return "bad-instruction";
    case Outcome::Stalled: return "stalled";
    case Outcome::NotDispatched: return "not-dispatched";
    case Outcome::EntryFailed: return "entry-failed";
    case Outcome::SetupError: return "setup-error";
    case Outcome::HarnessFault: return "host-fault";
  }
  return "?";
}

bool Harness::prepare(std::string& error) {
  image_base_ = options_.base ? alignUp(options_.base, kPage) : alignUp(image_.image_base, kPage);
  image_size_ = alignUp(image_.size_of_image, kPage);
  if (image_size_ == 0) {
    error = "image claims SizeOfImage 0";
    return false;
  }
  if (image_size_ > 0x10000000ull) {
    error = "image claims an implausible SizeOfImage";
    return false;
  }

  relocated_.assign(static_cast<std::size_t>(image_size_), 0);

  const std::uint64_t headers = std::min<std::uint64_t>(image_.size_of_headers, image_size_);
  if (headers > 0 && headers <= image_.file.size()) {
    std::memcpy(relocated_.data(), image_.file.data(), static_cast<std::size_t>(headers));
  }

  for (const PeSection& section : image_.sections) {
    if (section.raw_size == 0 || section.raw_pointer >= image_.file.size()) continue;
    if (section.virtual_address >= image_size_) continue;
    const std::uint64_t room = image_size_ - section.virtual_address;
    const std::uint64_t copy = std::min<std::uint64_t>(
        std::min<std::uint64_t>(section.raw_size, section.virtual_size), room);
    if (copy == 0) continue;
    const std::uint64_t available = image_.file.size() - section.raw_pointer;
    const std::uint64_t take = std::min<std::uint64_t>(copy, available);
    if (take == 0) continue;
    std::memcpy(relocated_.data() + section.virtual_address,
                image_.file.data() + section.raw_pointer, static_cast<std::size_t>(take));
  }

  if (image_base_ != alignUp(image_.image_base, kPage)) {
    const std::int64_t delta = static_cast<std::int64_t>(image_base_) -
                               static_cast<std::int64_t>(image_.image_base);
    for (const PeRelocation& relocation : image_.relocations) {
      // Overflow-safe: `rva + 8 > size` wraps for an rva near the top of the
      // space and lets a bogus entry write eight bytes past the buffer.
      if (relocation.rva > image_size_ - 8) continue;
      std::uint8_t* slot = relocated_.data() + relocation.rva;
      if (relocation.type == 10) {  // IMAGE_REL_BASED_DIR64
        std::uint64_t value = 0;
        std::memcpy(&value, slot, sizeof(value));
        value = static_cast<std::uint64_t>(static_cast<std::int64_t>(value) + delta);
        std::memcpy(slot, &value, sizeof(value));
      } else if (relocation.type == 3) {  // IMAGE_REL_BASED_HIGHLOW
        std::uint32_t value = 0;
        std::memcpy(&value, slot, sizeof(value));
        value = static_cast<std::uint32_t>(static_cast<std::int64_t>(value) + delta);
        std::memcpy(slot, &value, sizeof(value));
      }
    }
  }

  // Stack cookie. MSVC emits /GS into every driver it compiles; the check
  // routine loads __security_cookie and fastfails on either 0 or the compile
  // time default 0x2B992DDFA232. The kernel randomises the slot before
  // DriverEntry runs, so a file image would die at the first stack check on a
  // perfectly good driver. The routine names its own constant in a `mov rcx,
  // imm64`; the cookie sits at [rip + disp32] seven bytes earlier.
  {
    static const std::uint8_t kStamp[] = {0x48, 0xB9, 0x32, 0xA2, 0xDF,
                                          0x2D, 0x99, 0x2B, 0x00, 0x00};
    constexpr std::uint64_t kSeed = 0x9E37'79B9'7F4A'7C14ull;

    for (const PeSection& section : image_.sections) {
      if (section.raw_size < 32) continue;
      if (section.raw_pointer + section.raw_size > image_.file.size()) continue;
      const std::uint8_t* data = image_.file.data() + section.raw_pointer;
      const std::size_t size = section.raw_size;
      const std::size_t needed = 12 + sizeof(kStamp);

      for (std::size_t i = 0; i + needed <= size; ++i) {
        if (data[i] != 0x48 || data[i + 1] != 0x8B || data[i + 2] != 0x05) continue;
        if (data[i + 7] != 0x48 || data[i + 8] != 0x85 || data[i + 9] != 0xC0) continue;
        if (data[i + 10] != 0x74) continue;
        if (std::memcmp(data + i + 12, kStamp, sizeof(kStamp)) != 0) continue;

        const std::int32_t displacement = static_cast<std::int32_t>(
            static_cast<std::uint32_t>(data[i + 3]) |
            (static_cast<std::uint32_t>(data[i + 4]) << 8) |
            (static_cast<std::uint32_t>(data[i + 5]) << 16) |
            (static_cast<std::uint32_t>(data[i + 6]) << 24));

        const std::int64_t instruction_end =
            static_cast<std::int64_t>(section.virtual_address) + static_cast<std::int64_t>(i) + 7;
        const std::int64_t cookie_rva = instruction_end + displacement;
        if (cookie_rva < 0 || cookie_rva + 16 > static_cast<std::int64_t>(image_size_)) continue;

        const std::uint64_t complement = ~kSeed;
        std::memcpy(relocated_.data() + cookie_rva, &kSeed, sizeof(kSeed));
        std::memcpy(relocated_.data() + cookie_rva + 8, &complement, sizeof(complement));

        std::ostringstream message;
        message << "seeded __security_cookie at rva 0x" << std::hex << cookie_rva
                << " (the image was never randomised)";
        warnings_.push_back(message.str());
        i = size;
        break;
      }
    }
  }

  // Import stubs. One 16-byte slot each, at an address no driver can reach by
  // accident; the IAT is patched inside the relocated image, so the per-run
  // cost of "resolving imports" is one memcpy of the image.
  stub_names_.clear();
  stub_names_.reserve(image_.imports.size());
  for (const PeImport& entry : image_.imports) {
    stub_names_.push_back(entry.by_ordinal ? entry.module + "!#" + std::to_string(entry.ordinal)
                                           : entry.name);
  }

  const std::uint64_t count = std::max<std::uint64_t>(stub_names_.size(), 1);
  stub_size_ = alignUp(count * 16 + 16, kPage);
  stub_base_ = alignUp(image_base_ + image_size_ + 0x100000, kPage);
  done_stub_ = stub_base_ + stub_names_.size() * 16;

  for (std::size_t index = 0; index < stub_names_.size(); ++index) {
    const std::uint64_t stub = stub_base_ + index * 16;
    const std::uint64_t slot = image_.imports[index].iat_rva;
    // Same wrap as the relocation loop: one malformed import descriptor must
    // not be able to write outside the image buffer.
    if (slot > image_size_ - 8) {
      warnings_.push_back("import descriptor points outside the image at rva 0x" +
                          [&] {
                            std::ostringstream text;
                            text << std::hex << slot;
                            return text.str();
                          }());
      continue;
    }
    std::memcpy(relocated_.data() + slot, &stub, sizeof(stub));
  }

  image_entry_ = image_base_ + image_.entry_rva;
  const PeExport* driver_entry = image_.findExport("DriverEntry");
  entry_ = driver_entry ? image_base_ + driver_entry->rva : image_entry_;

  shifted_ = image_base_ != alignUp(image_.image_base, kPage);
  prepared_ = true;
  return true;
}

// ─────────────────────────────────────────────────────────────
// The guard around one execution
// ─────────────────────────────────────────────────────────────
namespace {

// MSVC refuses `__try` in any function that needs object unwinding (C2712), so
// the guarded work sits behind a function pointer that cannot be inlined into
// the frame that holds the handler. What this buys: a fault raised inside the
// emulator -- Unicorn's JIT, its register cache, its memory bookkeeping -- ends
// one execution instead of the process. A campaign of fifty thousand runs is
// worthless if run fourteen thousand can kill it, and the fault is reported with
// its code rather than swallowed.
struct GuardedExecution {
  Harness* harness{nullptr};
  const FuzzInput* input{nullptr};
  Harness::Run* result{nullptr};
};

void runGuarded(void* raw) {
  auto* call = static_cast<GuardedExecution*>(raw);
  // Built here and assigned in one go, so an exception halfway through leaves
  // the caller's Run untouched instead of half-written.
  const Harness::Run run = call->harness->executeInner(*call->input);
  *call->result = run;
}

unsigned long trapCode(void (*work)(void*), void* context) {
  __try {
    work(context);
    return 0;
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return static_cast<unsigned long>(GetExceptionCode());
  }
}

}  // namespace

Harness::Run Harness::execute(const FuzzInput& input) {
  Run run;
  GuardedExecution call{this, &input, &run};
  const unsigned long code = trapCode(&runGuarded, &call);
  if (code == 0) return run;

  // Reaching here means the host process took an access violation (or anything
  // else the OS reports as one) while the emulator was running. The engine that
  // was live at the time is leaked on purpose: unwinding into a frame the trap
  // interrupted is exactly what is not safe to do.
  run = Run{};
  run.outcome = Outcome::HarnessFault;
  char buffer[160];
  std::snprintf(buffer, sizeof(buffer),
                "host exception 0x%08lX while emulating (engine abandoned)", code);
  run.detail = buffer;
  return run;
}

Harness::Run Harness::executeInner(const FuzzInput& input) {
  Run run;
  call_log_.clear();
  warnings_.clear();
  device_types_.clear();
  std::memset(bitmap_, 0, kBitmapSize);

  if (!prepared_) {
    run.detail = "harness was not prepared";
    return run;
  }

  const std::uint64_t fingerprint = input.fingerprint();

  Machine machine;
  machine.owner = this;
  machine.right_align = (fingerprint & 1) != 0;

  std::string error;
  if (!machine.setup(error)) {
    run.outcome = Outcome::SetupError;
    run.detail = error;
    return run;
  }

  machine.counting = options_.count_entry_coverage;
  std::uint32_t entry_status = 0;
  const bool entry_returned = machine.runEntry(entry_, entry_status);

  if (machine.probe_failed) {
    run.outcome = Outcome::ProbeViolation;
    run.detail = "DriverEntry probed an address outside user space";
    return run;
  }
  if (machine.fault_seen) {
    // A fault in DriverEntry is almost always a missing stub, not a bug the
    // caller can trigger: the same code runs once, before any input exists.
    // It is reported as an entry failure so a campaign refuses to fuzz rather
    // than writing an unreproducible "finding" against an input that cannot
    // influence it.
    run.outcome = Outcome::EntryFailed;
    run.fault_address = machine.fault_address;
    run.fault_rva = machine.fault_rva;
    run.fault_size = machine.fault_size;
    run.fault_access = machine.fault_access;
    char buffer[128];
    std::snprintf(buffer, sizeof(buffer), "DriverEntry %s unmapped memory at rva 0x%llx",
                  machine.fault_access == 3 ? "executed" : "touched",
                  static_cast<unsigned long long>(machine.fault_rva));
    run.detail = buffer;
    return run;
  }
  if (!entry_returned || !ntSuccess(entry_status)) {
    run.outcome = Outcome::EntryFailed;
    run.status = entry_status;
    run.detail = entry_returned ? "DriverEntry returned an error status"
                                : "DriverEntry never returned";
    // Last few imports before the entry path stopped. Without this the only
    // thing a stalled image reports is "never returned", which says nothing
    // about which stub the driver was waiting on.
    if (!entry_returned && !call_log_.empty()) {
      const std::size_t count = std::min<std::size_t>(call_log_.size(), 3);
      std::ostringstream text;
      text << run.detail << " (last imports: ";
      for (std::size_t index = call_log_.size() - count; index < call_log_.size(); ++index) {
        if (index != call_log_.size() - count) text << ", ";
        text << call_log_[index];
      }
      text << ")";
      run.detail = text.str();
    }
    return run;
  }

  std::uint64_t dispatch = 0;
  machine.read(machine.driver_object + kobj::kDriverMajorFunction +
                   kobj::kMajorDeviceControl * 8,
               &dispatch, sizeof(dispatch));
  if (dispatch == 0) {
    run.outcome = Outcome::NotDispatched;
    run.detail = "MajorFunction[IRP_MJ_DEVICE_CONTROL] is null";
    return run;
  }
  dispatch_ = dispatch;

  // ── build the request ──────────────────────────────────────
  const std::uint32_t ioctl = input.ioctl;
  const std::uint32_t method = ioctlMethod(ioctl);
  const std::uint64_t input_length = input.data.size();
  const std::uint64_t output_length = input.output_length;
  const std::uint64_t widest = std::max(input_length, output_length);

  // User-mode arena: one contiguous copy of everything the caller owns, laid
  // out the way DeviceIoControl would have it. Guarded so the driver cannot
  // read past the end without faulting.
  machine.user_buffer = arena::kUserBuffer;
  if (input_length > 0) {
    if (machine.user_buffer + input_length > arena::kUserBase + arena::kUserSize) {
      run.outcome = Outcome::SetupError;
      run.detail = "input does not fit the user-mode arena";
      return run;
    }
    machine.write(machine.user_buffer, input.data.data(),
                  static_cast<std::size_t>(input_length));
  }
  const std::uint64_t user_output = machine.user_buffer + alignUp(input_length, 16);

  std::uint64_t system_buffer = 0;
  if (widest > 0) {
    system_buffer = machine.allocate(widest);
    if (system_buffer == 0) {
      run.outcome = Outcome::SetupError;
      run.detail = "out of pool for the system buffer";
      return run;
    }
    if (input_length > 0) {
      machine.write(system_buffer, input.data.data(), static_cast<std::size_t>(input_length));
    }
  }

  std::uint64_t mdl = 0;
  if (method == kMethodInDirect || method == kMethodOutDirect) {
    mdl = machine.allocate(kMdlSize);
    if (mdl != 0) {
      const std::uint16_t mdl_size = static_cast<std::uint16_t>(kMdlSize);
      const std::uint16_t flags = static_cast<std::uint16_t>(kMdlMappedToSystemVa | kMdlPagesLocked);
      const std::uint32_t byte_count = static_cast<std::uint32_t>(std::min<std::uint64_t>(widest, 0xFFFFFFFF));
      machine.write(mdl + 0x08, &mdl_size, sizeof(mdl_size));
      machine.write(mdl + 0x0A, &flags, sizeof(flags));
      machine.write(mdl + 0x18, &machine.user_buffer, sizeof(machine.user_buffer));
      machine.write(mdl + 0x20, &machine.user_buffer, sizeof(machine.user_buffer));
      machine.write(mdl + 0x28, &byte_count, sizeof(byte_count));
    }
  }

  const std::uint64_t irp = machine.allocate(kIrpSize);
  if (irp == 0) {
    run.outcome = Outcome::SetupError;
    run.detail = "out of pool for the IRP";
    return run;
  }

  const std::uint64_t stack_location = irp + kobj::kIrpHeaderSize;
  const std::uint8_t major = static_cast<std::uint8_t>(kobj::kMajorDeviceControl);
  const std::uint8_t requestor = options_.user_requestor ? 1 : 0;  // UserMode

  machine.write(irp + kobj::kIrpCurrentStackLocation, &stack_location, sizeof(stack_location));
  machine.write(irp + kobj::kIrpMdlAddress, &mdl, sizeof(mdl));
  machine.write(irp + kobj::kIrpSystemBuffer, &system_buffer, sizeof(system_buffer));
  machine.write(irp + kobj::kIrpRequestorMode, &requestor, sizeof(requestor));
  machine.write(irp + kobj::kIrpUserBuffer, &user_output, sizeof(user_output));

  machine.write(stack_location, &major, 1);
  machine.write(stack_location + 0x08 + kobj::kIoctlOutputLength, &input.output_length,
                sizeof(input.output_length));
  const std::uint32_t input_length32 = static_cast<std::uint32_t>(input_length);
  machine.write(stack_location + 0x08 + kobj::kIoctlInputLength, &input_length32,
                sizeof(input_length32));
  machine.write(stack_location + 0x08 + kobj::kIoctlCode, &ioctl, sizeof(ioctl));
  // Type3InputBuffer is what METHOD_NEITHER handlers dereference, and it is
  // whatever the caller passed -- not something the I/O manager validated.
  machine.write(stack_location + 0x08 + kobj::kIoctlType3Buffer, &machine.user_buffer,
                sizeof(machine.user_buffer));
  machine.write(stack_location + kobj::kStackDeviceObject, &machine.device_object,
                sizeof(machine.device_object));
  machine.write(stack_location + kobj::kStackFileObject, &machine.file_object,
                sizeof(machine.file_object));

  // ── dispatch ───────────────────────────────────────────────
  machine.counting = true;
  machine.prev_block = 0;
  machine.last_block = 0;

  const std::uint64_t device = machine.device_object != 0 ? machine.device_object
                                                           : machine.driver_object;
  const std::uint64_t rsp = kStackBase + alignUp(options_.stack_size, kPage) - 0x100;
  machine.writeU64(rsp, done_stub_);
  machine.setReg(UC_X86_REG_RSP, rsp);
  machine.setReg(UC_X86_REG_RCX, device);
  machine.setReg(UC_X86_REG_RDX, irp);

  const uc_err status =
      uc_emu_start(machine.engine, dispatch, done_stub_, options_.timeout_ms * 1000,
                   options_.max_instructions);

  if (machine.probe_failed) {
    run.outcome = Outcome::ProbeViolation;
    char buffer[48];
    std::snprintf(buffer, sizeof(buffer), "probe rejected 0x%llx",
                  static_cast<unsigned long long>(machine.probe_address));
    run.detail = buffer;
    return run;
  }
  if (machine.fault_seen) {
    run.outcome = Outcome::Fault;
    run.fault_address = machine.fault_address;
    run.fault_rva = machine.fault_rva;
    run.fault_size = machine.fault_size;
    run.fault_access = machine.fault_access;
    run.detail = std::string(machine.fault_access == 3 ? "executed" : "touched") +
                 " unmapped memory";
    return run;
  }
  if (status == UC_ERR_INSN_INVALID) {
    run.outcome = Outcome::BadInstruction;
    // The decode failed at RIP, which is the bad target rather than an
    // instruction. Same rule as noteFault: attribute it to the block that
    // transferred control there.
    const std::uint64_t rip = machine.reg(UC_X86_REG_RIP);
    const bool inside = rip >= image_base_ && rip < image_base_ + image_size_;
    const std::uint64_t site = inside ? rip : machine.last_block;
    run.fault_rva = site >= image_base_ ? site - image_base_ : 0;
    run.fault_address = rip;
    run.fault_access = 3;  // it is an execution fault; say so
    run.detail = "invalid instruction -- control flow left the image";
    return run;
  }
  if (machine.reg(UC_X86_REG_RIP) != done_stub_) {
    run.outcome = Outcome::Stalled;
    run.detail = status == UC_ERR_OK ? "budget exhausted" : uc_strerror(status);
    return run;
  }

  std::uint32_t io_status = 0;
  std::uint64_t information = 0;
  machine.read(irp + kobj::kIrpIoStatus, &io_status, sizeof(io_status));
  machine.read(irp + kobj::kIrpIoStatus + 0x08, &information, sizeof(information));

  run.outcome = Outcome::Returned;
  run.status = io_status;
  run.information = static_cast<std::uint32_t>(information);
  return run;
}

std::string Harness::Run::signature() const {
  if (!crashed()) return "no-crash";
  std::ostringstream text;
  // The bucket, not the instruction. A byte-copy loop compiles to a dozen
  // unrolled stores a few bytes apart, and an instruction-precise signature
  // reports one bad memcpy as twenty-six separate findings. The page is the
  // smallest unit that stays stable across the unrolling, and the exact
  // instruction is still in the crash record under fault.rva.
  constexpr std::uint64_t kSiteMask = ~static_cast<std::uint64_t>(0xFFF);
  text << (outcome == Outcome::BadInstruction ? "wild-jump" : "memory-fault") << "@0x" << std::hex
       << (fault_rva & kSiteMask) << ":" << static_cast<int>(fault_access);
  return text.str();
}
