// Engine churn test: opens and closes a Unicorn engine N times while mapping
// the same shape of address space the harness maps -- image, stack, arena and a
// guard-paged pool -- and watches the working set.
//
// It exists to answer one question that is otherwise guesswork: when a long
// campaign dies somewhere inside the emulator, is the cause a leak or a
// fragmentation in the engine itself, or is it a bug in the harness? Run it
// with the same pool block count a campaign reaches and watch for the first
// map that fails.
//
//   churn <engines> [pool_blocks]
#include <cstdio>
#include <cstdlib>
#include <windows.h>
#include <psapi.h>
#include <unicorn/unicorn.h>

static size_t workingSetMB() {
  PROCESS_MEMORY_COUNTERS_EX counters{};
  GetProcessMemoryInfo(GetCurrentProcess(),
                       reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&counters),
                       sizeof(counters));
  return counters.WorkingSetSize / (1024 * 1024);
}

int main(int argc, char** argv) {
  const int count = argc > 1 ? std::atoi(argv[1]) : 1000;
  const int blocks = argc > 2 ? std::atoi(argv[2]) : 0;

  for (int i = 0; i < count; ++i) {
    uc_engine* engine = nullptr;
    uc_err status = uc_open(UC_ARCH_X86, UC_MODE_64, &engine);
    if (status != UC_ERR_OK) {
      std::printf("open failed at engine %d: %s\n", i, uc_strerror(status));
      return 1;
    }
    status = uc_mem_map(engine, 0x1C0000000ull, 0x22000, UC_PROT_ALL);
    if (status != UC_ERR_OK) {
      std::printf("image map failed at engine %d: %s\n", i, uc_strerror(status));
      return 1;
    }
    uc_mem_map(engine, 0x600000000000ull + 0x22000ull, 0x1000, UC_PROT_ALL);
    uc_mem_map(engine, 0x0000700000000000ull, 0x100000, UC_PROT_ALL);
    uc_mem_map(engine, 0x0000000000200000ull, 0x100000, UC_PROT_ALL);

    // The pool: one page per block plus an unmapped guard page between each
    // pair, exactly as Harness::Machine::allocate lays it out. This is the shape
    // that a driver hammering ExAllocatePoolWithTag turns into thousands of
    // separate host mappings in a single execution.
    for (int block = 0; block < blocks; ++block) {
      const unsigned long long start = 0x600000000000ull + 0x300000ull +
                                       static_cast<unsigned long long>(block) * 0x2000ull;
      status = uc_mem_map(engine, start, 0x1000, UC_PROT_ALL);
      if (status != UC_ERR_OK) {
        std::printf("pool map failed at engine %d block %d: %s\n", i, block,
                    uc_strerror(status));
        uc_close(engine);
        return 1;
      }
    }
    uc_close(engine);

    if (i % 250 == 0) {
      std::printf("%5d  rss %zu MB\n", i, workingSetMB());
      std::fflush(stdout);
    }
  }
  std::printf("done %d engines, %d blocks each, rss %zu MB\n", count, blocks, workingSetMB());
  return 0;
}
