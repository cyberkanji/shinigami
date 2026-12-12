# shinigami

Coverage-guided IOCTL fuzzer for Windows kernel drivers. Runs drivers in an
emulated x86-64 kernel address space so a bug in a driver handling
`IRP_MJ_DEVICE_CONTROL` shows up as a fault inside Unicorn instead of a bugcheck
on the machine.

```
shinigami --driver C:\Windows\System32\drivers\beep.sys
shinigami --driver driver.sys --harvest-only
shinigami --scan C:\Windows\System32\drivers --iterations 2000
```

Part of the same bench as [meido](../meido) — meido proved a driver's
`DriverEntry` could be run outside a kernel; shinigami takes the next step and
puts a mutator on top of it.

---

## Why emulation and not a VM

A bugcheck ends the machine that found it. That is fine for a human at a
keyboard and useless for a fuzzer: every crash costs a reboot, and a driver
that corrupts its own state pollutes the next run. Unicorn gives each
execution its own address space, so a fault is a return value, not an outage,
and the input that caused it can be replayed exactly.

---

## How it works

```
image ──► harvest IOCTLs ──► distinguish ──► seed ──► mutate ──► emulate ──► triage
             (pattern scan)   (run each one)          │           │           │
                                                      ▼           ▼           ▼
                                               edge bitmap    guard-page   reproduce
                                               decides keep     pool       + minimise
```

### 1. Harvest

The IOCTL code space is 2³². A driver answers to a handful of values inside it,
so guessing finds nothing. `harvestIoctls` byte-scans executable sections for
32-bit immediates that name a `FILE_DEVICE_*` in their high half:

| encoding | what it is |
|---|---|
| `cmp eax, imm32` / `sub eax, imm32` | `if (code == CONST)` after a load |
| `cmp/sub r32, imm32` (0x81) | the same with a register the compiler picked |
| `mov r32, imm32` | `switch` lowered to `mov eax, base; sub; jmp [table]` |
| `cmp [rip+disp32], imm32` | a comparison against a stored dword |
| `lea r32, [reg - disp32]` | the negated base of a jump table |

It is a pattern scan, not a disassembler. `sub` and the negated `lea` matter:
a dense switch compiles to one `sub` with the base and then `sub reg, 4` for
every following case, so a scan that only reads positive immediates finds the
first code of a table and none of the rest.

Two things keep the output usable. When the driver created a device, only codes
whose device field matches the type it passed to `IoCreateDevice` survive — and
the device type is read from `r9`, where the x64 calling convention puts the
fourth argument, not `r8`. And the result is thinned per device type — sixteen
evenly spaced codes each — rather than truncated at the top, which would let one
stray `FILE_DEVICE_BEEP` constant in the CRT fill the whole budget and hide the
codes the driver actually serves.

On `beep.sys` it finds one code, `0x00010000`, which is `IOCTL_BEEP_SET`. That
is the whole answer, from a 10 KB binary with no export table.

### 2. Distinguish

A pattern scan cannot tell a code from a constant that looks like one. The
harness can, because it can run the thing.

For each device type the driver created, one control request goes in with
function number 1023 — a code no driver answers. That records two facts about
the unknown-code path: the status it returns and the set of basic blocks it
touches. Then every candidate is executed once. A candidate survives if it
returns a different status **or** reaches a block the control never reached.

The second test earns its place on drivers that answer
`STATUS_INVALID_PARAMETER` to every empty request: status alone calls those
indistinguishable, the edge set does not. On `netbt.sys` 256 candidates all
return `0xC0000184` on exactly the control path and none survive; on
`nvhda64v.sys` 3 of 62 do.

A driver with zero survivors is finished, and says so: nothing it answers is
distinguishable from a code it does not know, so there is nothing to fuzz.

### 3. Seed

What survived the distinction pass becomes the corpus, and the mutator draws its
IOCTL codes from that list rather than from the raw harvest. Codes that harvest
alone found and distinction rejected are never sent again.

### 4. Mutate

Havoc stack, one to four operators per input:

| operator | why |
|---|---|
| IOCTL pick from the distinguished set | keeps the request on a handler that exists |
| neighbouring function numbers | the compiler folds all but the first case into `sub edx, 4`, so the scan finds the base and nothing else |
| length to interesting value | 0, 1, page boundary, `0x10000` |
| bit flip, byte set | the usual |
| 32-bit interesting value | `0x7FFFFFFF`, `0x80000000`, `0xFFFFFFFF` |
| **64-bit pointer injection** | half real arena addresses, half boundary values |
| block insert / erase | grows and shrinks a structure past its length field |
| splice from another input | recombines payloads that each reached somewhere |

Pointer injection is the operator that matters for drivers. Most of the
interesting bugs live behind a field the handler treats as an address, and a
driver that has just dereferenced a pointer it accepted will keep going and
dereference the next one.

### 5. Emulate

Each execution gets a fresh `uc_engine` with:

- the image, relocated and with the IAT pre-patched to stub addresses,
- a 1 MiB stack,
- a guard-paged pool,
- 1 MiB of mimic user-mode address space holding the caller's copy of the
  request,
- a synthetic `DRIVER_OBJECT`, `DEVICE_OBJECT` and `FILE_OBJECT`,
- an `IRP` whose stack location carries the IOCTL code and both lengths, and
  whose `MdlAddress`, `SystemBuffer`, `UserBuffer` and `Type3InputBuffer` are
  all routed to real memory according to the IOCTL's transfer method.

`DriverEntry` runs once per execution against the synthetic driver object, then
`MajorFunction[IRP_MJ_DEVICE_CONTROL]` is called with the request. 50 imports
are modelled; the rest return a status that makes the driver take its
first-install or not-found path rather than an uninitialised one.

A guest fault is a finding. A *host* fault is a bug in this tool or in the
emulator, and it is handled as one: the call into the engine is wrapped in a
structured exception frame, and an access violation inside Unicorn's JIT ends
that single execution with `host-fault`, leaks the engine deliberately, and lets
the campaign continue. The count goes into `report.json` and onto the summary.
Before that guard existed, one bad input at run 14,000 ended the whole campaign
with a `c0000005` and no record of which input did it.

### 6. Coverage

A `UC_HOOK_BLOCK` hook over the image maintains an AFL-style edge bitmap:
`index = (cur >> 4) ^ (prev >> 1)`, one byte per edge, saturating at 255. An
input that sets a bit nothing else has set joins the corpus and becomes a
parent. That is the only admission rule.

### 7. Triage

A fault is only written to disk after it reproduces in a second, independent
engine at the same instruction, and then it is shrunk: truncation, byte
zeroing, output length. Typical result is a 48-byte input cut to 8.

Two faults that differ only in the pointer they hit collapse to one signature —
same page, same access, same bug. **The page, not the exact instruction**: one
bad byte-copy loop compiles to a dozen unrolled stores a few bytes apart, and an
instruction-precise signature reports that single bug twenty-six times. The
exact instruction is still in the record under `fault.rva`; the signature is
what dedupes.

A wild jump is attributed to the block that made the jump, not to its target.
RIP at a fetch fault is already the address that could not be fetched, so using
it verbatim made one bad function pointer look like 587 crashes — every random
destination its own signature. The block that transferred control is the site a
fix would change and the thing that collapses.

---

## The guard-paged pool

This is the detail that decides whether the tool can see heap bugs at all.

A naive harness gives the driver one large heap. A write one byte past a pool
allocation lands in the next allocation, silently, and the overflow is
invisible. Here every block gets its own page plus an unmapped hole behind it,
so the write lands on a page that does not exist and the memory hook fires with
the exact address and the instruction that touched it.

Placement alternates by input: right-aligned blocks put the tail against the
guard (catches overflow), left-aligned blocks put the front against the
previous hole (catches underflow). The polarity is derived from the input's
fingerprint, so a saved input always reproduces the layout it ran under.

---

## Probing is modelled, not skipped

`ProbeForRead` and `ProbeForWrite` exist so the kernel can reject a bad
user-mode pointer before a driver dereferences it. The real routine raises
`STATUS_ACCESS_VIOLATION`; the harness cannot raise, so the range check is done
here and a bad range stops the run as `probe-rejected`.

That distinction is the point. A driver that probes and rejects is behaving
correctly and produces no finding. A driver that skips the probe dereferences
the pointer and faults. Both look identical to a harness that stubs `ProbeForRead`
as a no-op, and the second is the bug.

---

## The dashboard

```
╔═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════╗
║                                         ██  s h i n i g a m i  ██   死神                                          ║
║                   irp_mj_device_control fuzzer  ·  unicorn x86-64  ·  one engine per execution                    ║
╠═ target ══════════════════════════════════════════════════════════════════════════════════════════════════════════╣
║ driver nvhda64v.sys   base 0x1C0000000                                                                            ║
║ entry  0x1C0004210   image 0x1E2000   devices 1                                                                   ║
║ codes  11 of 63 distinguished   seeds 11                                                                          ║
╠═ throughput ══════════════════════════════════════════════════════════════════════════════════════════════════════╣
║ runs 18,422/200,000  ▇█▆▇█▆▇█▇▇▆▇█▆▇█▆▇█▇▇▆▇█▆▇█▆▇█▇▇▆▇█▆▇█▆▇█▇▇▆▇█▆▇█▆▇█▇▇▆     214/s                            ║
║ ███████░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░    9%  01:26             ● fuzz ║
║ edges 317   corpus 42   stalls 3   crashes 2                                                                      ║
╠═ coverage ════════════════════════════════════════════════════════════════════════════════════════════════════════╣
║ heat ▁▁▄▄▇▇▁▅▅██▂▅▅██▃▆▆▁▁▄▇▇▁▁▅██▂▂▅██▃▃▆▁▁▄▄▇▁▁▅▅█▂▂▅▅█▃▃▆▆▁▄▄▇▇▁▅▅██▂▅▅██▃▆▆▁▁▄▇▇▁▁▅██▂▂▅██▃▃▆▁▁▄▄▇▁▁▅▅█▂▂▅▅█  ║
║ codes ███▒███░███                                                                                    10 hit 9 new ║
╠═ crashes ═════════════════════════════════════════════════════════════════════════════════════════════════════════╣
║ ▸ memory-fault@0x1A20:2            write 4b @ 0x0                                              0x00222004      8b ║
║ ▸ wild-jump@0x3C10:3               jump -> 0x414141414141                                      0x0022A00C      4b ║
║                                                                                                                   ║
╠═ live ════════════════════════════════════════════════════════════════════════════════════════════════════════════╣
║                                                                                                                   ║
║                                                                                                                   ║
║                                                                                                                   ║
║                                                                                                                   ║
║                                                                                                                   ║
║                                                                                                                   ║
║                                                                                                                   ║
║                                                                                                                   ║
║                                                                                                                   ║
║                                                                                                                   ║
║                                                                                                                   ║
║ +7 edges   0x00222004   48 bytes                                                                                  ║
║ +2 edges   0x0022A00C   12 bytes                                                                                  ║
║ +5 edges   0x0022E010   64 bytes                                                                                  ║
║ s seed   0x0022A004 (FILE_DEVICE_UNKNOWN, METHOD_OUT_DIRECT, FILE_ANY_ACCESS, function 2049)                      ║
║ +1 edges   0x00226018   4 bytes                                                                                   ║
║ +9 edges   0x00222004   96 bytes                                                                                  ║
║ ! memory-fault@0x1A20:2   ioctl 0x00222004   8b                                                                   ║
║ +3 edges   0x0022A010   20 bytes                                                                                  ║
║ ● seed 1   out shinigami-out   thread 1   determinism over throughput                                             ║
╚═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════╝
```

What each row is actually for:

- **heat** — coverage density in 64 buckets across the edge bitmap, scaled to
  the busiest bucket. The counters say how many edges were found; this says
  *where*, which is the difference between watching a number and watching a
  fuzzer walk into a handler.
- **codes** — one cell per distinguished IOCTL. `░` never sent, `▒` sent, `█`
  sent and reached an edge nothing else had. The smallest honest answer to "is
  the mutator touching the codes the driver actually serves".
- **phase** — `distinguish`, `seed`, `fuzz`. The distinction pass is the second
  longest part of a run and without a phase clock it looks like a hang.
- **flash** — a new crash lights the whole frame for 400 ms. It is the only
  animation here that exists purely to make sure the finding is seen.

Every row is exactly `width` cells. The frame counts display width, not bytes
and not code points: box glyphs are three bytes and one cell, the kanji in the
banner are three bytes and two cells, and ANSI escapes are five bytes and no
cells. All three mistakes put the right border somewhere different on every
row. `--ui-preview` draws one frame and exits, so the layout can be checked
over a pipe; `SHINIGAMI_FORCE_TUI=1` does the same for a recording.

The dashboard writes to the alternate screen and restores it in its destructor,
so `ctrl-c` leaves the terminal as it was. When stdout is not a terminal it
stays out of the way and the plain-line output takes over.

---

## CLI

| flag | what it does |
|---|---|
| `--driver <path>` | PE image to fuzz |
| `--scan <dir>` | every `.sys` in the folder, one probe each, writes `scan.md` |
| `--ioctls <list>` | comma-separated codes; skips harvest and distinction |
| `--replay <file>` | re-run one saved input `--iterations` times and report the outcome |
| `--iterations <n>` | executions per driver (default 20000) |
| `--seed <n>` | mutation seed; the same seed replays the campaign |
| `--out <dir>` | corpus, crashes and report (default `shinigami-out`) |
| `--budget <ms>` | wall-clock ceiling, 0 = none |
| `--timeout <ms>` | wall clock per execution (default 100) |
| `--max-instructions <n>` | instruction ceiling per execution (default 300000) |
| `--kernel-requestor` | `RequestorMode = KernelMode` instead of `UserMode` |
| `--no-minimize` | keep crash inputs at full size |
| `--list-ioctls` | print the harvested codes before fuzzing |
| `--harvest-only` | print the harvested codes and exit |
| `--no-tui` | plain lines instead of the live dashboard |
| `--ui-preview` | draw one dashboard frame and exit |
| `--verbose` | per-execution detail for interesting runs |
| `--quiet` | only the crash lines and the summary |

Exit codes: `0` clean, `1` nothing to fuzz or bad input, `2` crashes found,
`3` a replay hit a host fault.

---

## Output

```
shinigami-out/
  report.json          executions, edges, corpus size, crash list
  corpus/000123.json   every input that found a new edge
  crashes/crash-0001.json
```

`report.json` carries `executions`, `ioctls`, `seeds`, `edges`, `corpus`,
`stalls`, `host_faults` and the crash list. `host_faults` is not a crash count:
it is the number of executions the host had to abandon, and it belongs at zero.

A crash record:

```json
{
  "signature": "memory-fault@0xD000:2",
  "outcome": "fault",
  "detail": "touched unmapped memory",
  "reproducible": true,
  "fault": { "rva": "0xD290", "address": "0x50000010", "access": "write", "size": 8 },
  "status": "STATUS_SUCCESS (0x00000000)",
  "input": {
    "ioctl": "0x22A008",
    "ioctl_decoded": "0x0022A008 (FILE_DEVICE_UNKNOWN, METHOD_OUT_DIRECT, FILE_ANY_ACCESS, function 2050)",
    "output_length": 0,
    "input_length": 4,
    "input_hex": "00001000"
  },
  "minimization": { "original_length": 4, "minimized_length": 4, "runs": 4 }
}
```

`signature` is the deduped site — the page of the faulting instruction plus the
access. `fault.rva` is the exact instruction.

---

## Build

Unicorn 2.1.2 is the only dependency.

```powershell
cmake -B build -DUNICORN_ROOT=<unicorn source tree>
cmake --build build --config Release
```

`UNICORN_ROOT` must point at a tree that has already been built
(`cmake --build <tree>/build --target unicorn`). Omit it and CMake fetches and
builds Unicorn itself.

---

## Tests

`tests/testdrv` is a user-mode DLL shaped like a driver: a `DriverEntry` that
installs an `IRP_MJ_DEVICE_CONTROL` handler, and a handler that reads
`Parameters.DeviceIoControl` out of the IRP stack location the way WDM does. It
has three codes and two deliberate bugs — one trusts a length taken from the
request, one calls a function pointer taken from the request.

```powershell
cl /nologo /LD /O2 /GS- /EHsc tests\testdrv\testdrv.cpp /Fe:tests\bin\testdrv.dll
shinigami --driver tests\bin\testdrv.dll --iterations 20000
```

Both bugs come out, both reproduce, both minimise, and the run exits 2. It is
the regression test for the whole pipeline: harvest, distinction, mutation,
coverage, crash triage and the report writer all have to work for it to pass.
It also pins the dedup rule — the byte-copy bug must collapse to a handful of
signatures rather than one per unrolled store.

---

## Limits, stated plainly

- **Imports lie.** Anything not modelled returns a status that sends the driver
  down its not-found path. A driver that checks the return of an unmodelled API
  and then trusts its output buffer gets an uninitialised structure. Those show
  up as `entry-failed` and are refused, not reported.
- **Entry paths are shallow.** Most of what is installed in
  `System32\drivers` initialises far more code than one control request
  executes, and 471 of 475 images in the scan below never finish `DriverEntry`
  inside the budget. Network stacks loop on `RtlQueryFeatureConfiguration`;
  class drivers stall in `ClassInitializeEx`. That is a harness limitation, not
  a clean bill of health.
- **Guard pages catch cross-page overflow only.** A 16-byte buffer overflowed by
  8 bytes stays inside its page. Alignment padding hides small overflows.
- **No concurrency.** Drivers that race their own IOCTL handler are not
  modelled; there is one thread.
- **Signatures are page-bucketed.** Two genuinely different bugs in the same
  4 KB page collapse into one finding.
- **Stalls are not findings.** An instruction-budget stop is counted and
  dropped: it can be a real infinite loop or a stub that never completes.
- **This is a triage tool, not a harness for disclosure.** Every crash deserves
  a manual read before it becomes a sentence in a report.

---

## Results

`--scan C:\Windows\System32\drivers` runs a probe against every `.sys` in the
folder and writes a table of which ones expose a device-control surface. Most
do not: they handle create, close, read or write, or they are KMDF drivers
whose entry point is not `DriverEntry` at all.

475 images, 16.7 s.

| driver | ioctls | candidates | entry status |
|---|---|---|---|
| `beep.sys` | 1 | 1 | STATUS_INVALID_PARAMETER (0xC000000D) |
| `nvhda64v.sys` | 3 | 18 | STATUS_SUCCESS (0x00000000) |

2 of 475 images expose an IOCTL surface that survives distinction. Every other
image either has no device-control handler, no distinguishable code, or never
finishes `DriverEntry` inside the budget.

A full campaign against each of the three targets below:

| target | executions | edges | corpus | signatures |
|---|---|---|---|---|
| `beep.sys` | 20,002 | 11 | 6 | 0 |
| `nvhda64v.sys` | 20,065 | 27 | 9 | 1 |
| `tests/testdrv.dll` | 20,030 | 29 | 15 | 5 |

`beep.sys` returns `STATUS_PENDING (0x103)` for `IOCTL_BEEP_SET`, which is the
documented behaviour of that handler and a full round trip through
`DriverEntry`, `IoCreateDevice`, the I/O stack location and back.

`nvhda64v.sys` reaches a handler that dereferences a pointer it never
validated: one input byte of `00` under `0x00264800` gets a read of 8 bytes at
`0x69`, at image rva `0x1312A`. It reproduces on a second engine, minimises from
8 bytes to 1, and is the only signature on the page.

`tests/testdrv.dll` is the only target with bugs planted on purpose, and it is a
fixture: five signatures for two bugs is the dedup rule working, not a
discovery.

---

## Licence

MIT.
