# Poor DMA

[![Rust](https://img.shields.io/badge/language-Rust%202024-orange.svg)]()
[![Platform](https://img.shields.io/badge/platform-Windows%2011%20(24H2%20%7C%2025H2)-blue.svg)]()
[![License](https://img.shields.io/badge/license-MIT-green.svg)]()

> **Binaries and support:** prebuilt `poor_dma_server.exe` and `poor_dma_client.exe` are available on the [**hackvshack.net release thread**](https://hackvshack.net/threads/poor-dma-alternative-for-dma-cards-by-abusing-window-defender-driver-to-read-physical-memory.14277/). Use that thread for questions, setup help and troubleshooting. This repository is for source code, issues and pull requests.

> **Compatible projects:**
> - [**Wardogs**](https://hackvshack.net/threads/wardogs-free-dma-external-cheat-aimbot-makcu-wallhack-esp-magic-bullet-no-recoil-no-spread-etc-full-cheat.14353/) - aimbot (MAKCU), wallhack, ESP, magic bullet, no recoil, no spread
> - [**Fortnite**](https://hackvshack.net/threads/fortnite-free-dma-external-cheat-aimbot-makcu-wallhack-esp-for-players-bots-and-loot.14456/) - aimbot (MAKCU), wallhack, ESP for players, bots and loot
> - [**Rust**](https://hackvshack.net/threads/rust-free-dma-external-cheat-aimbot-makcu-wallhack-esp-for-players-scientists-crates-and-loot.14775/) - aimbot (MAKCU), wallhack, ESP for players, scientists, crates and loot

Remote memory introspection over LAN. Poor DMA turns a second Windows machine into a DMA-style analysis station without PCIe hardware. The target runs a minimal server that reads physical memory through `KslD.sys`, a Microsoft-signed Windows Defender diagnostic driver. The analysis machine does everything else.

![Reading the MZ header of PPL lsass.exe](assets/reading_mz_header_of_ppl_lsass.png)

*The client reads the `MZ` image header of `lsass.exe` from the analysis machine. Windows runs lsass as a Protected Process Light (PPL), which denies the process-handle rights `ReadProcessMemory` needs, even for elevated administrators. That protection is enforced on process handles, and Poor DMA never opens one. It reads physical RAM through the driver and translates virtual addresses in software, so the read succeeds regardless.*

## How it works

```text
+-------------------------+          +--------------------------+
| TARGET MACHINE          |          | ANALYSIS MACHINE         |
|                         |          |                          |
| poor_dma_server.exe     |   TCP    | poor_dma_client.exe      |
|   |                     |  39172   |   page-table walker      |
| KslD.sys physical reads | <------> |   process/module parsing |
|   |                     |          |   CR3/PFN recovery       |
| Physical RAM            |          |   caching, CLI, library  |
+-------------------------+          +--------------------------+
          UDP discovery on port 39171
```

- **Server (target):** drops `KslD.sys` into `System32\drivers\wd`, authorizes itself through `AllowedProcessName`, starts the service. On each connection it sends one bootstrap info frame (CPU CR3, RAM size, kernel base, export addresses, System EPROCESS, System DTB), then serves physical scatter reads. That is the entire request surface.
- **Client (analysis):** walks 4-level x64 page tables over those physical reads, enumerates processes and modules, recovers shuffled CR3 values, caches translations. Ships as an interactive CLI and a Rust library.

The driver's `MmCopyMemory` physical read primitive (sub-command `0x0C`) reads pages without bugchecking on unmapped regions. CPU control registers come from sub-command `0x02`.

## Requirements

- Target: Windows 11 x64 with administrator privileges. The server takes no arguments.
- Supported target builds: Windows 11 24H2 (26100) and 25H2 (26200). The client validates the target build at connect time and refuses unsupported offset profiles.
- Both machines on the same local subnet for UDP discovery and TCP streaming.

## Quick start

Run the server on the target, elevated:

```cmd
poor_dma_server.exe
```

Run the client on the analysis machine:

```cmd
poor_dma_client.exe
```

The client discovers the server by UDP broadcast and opens an interactive shell. To skip discovery, use `poor_dma_client.exe --server 192.168.1.100` or set the `POOR_DMA_SERVER` environment variable to an IP or `ip:port`.

## Commands

Commands work as CLI arguments or inside the shell:

```text
system                              System EPROCESS overview
processes                           all processes with PIDs and DTBs
modules explorer.exe                loaded modules of a process
explorer.exe                        main image base
explorer.exe ntdll.dll              named module base
fixcr3 explorer.exe                 force PFN CR3 recovery
explorer.exe 0x7FF712345678 64      read process virtual memory
0xFFFFF80012345678 8                read kernel virtual memory
read-process explorer.exe 0x7FF712345678 64
read-kernel 0xFFFFF80012345678 8
poll --count 1000 notepad.exe 0x7FF700000000 8    benchmark sequential reads
```

Processes can also be selected by PID with `pid:1234`.

## Library usage

`poor_dma_client` can be embedded into custom tools, analysis pipelines or dumpers:

```rust
use poor_dma_client::{MemoryClient, ReadSpan, ReadTarget};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut client = MemoryClient::connect_discovered()?;
    let target = ReadTarget::process_name("explorer.exe")?;

    // Batched scatter read of process virtual memory
    let spans = vec![
        ReadSpan::new(0x7FF700001000, 8)?,
        ReadSpan::new(0x7FF700002000, 16)?,
    ];

    let results = client.read_scatter(&target, &spans)?;
    println!("Retrieved {} memory segments over LAN.", results.len());
    Ok(())
}
```

`MemoryClient` also exposes `read_physical` and `read_physical_scatter` for raw physical access, plus `read_u32` and `read_u64` helpers. Virtual reads accept `ReadTarget::Kernel`, `ReadTarget::process_name` and `ReadTarget::process_pid`.

## CR3 shuffling recovery

When a process hides its DirectoryTableBase in `EPROCESS`, the client recovers it from the PFN database:

1. Locates `MmPfnDatabase` at runtime from the `MmGetVirtualForPhysical` prologue, without debugging symbols.
2. Scans active page frames for self-referencing PML4 roots that match the System process pattern.
3. Validates candidates against the target's PEB loader list.

`fixcr3` forces this recovery path. Normal reads fall back to it automatically when the EPROCESS DTB candidates fail validation.

Tested and working against Easy Anti-Cheat in Rust and Fortnite, and BattlEye in War Thunder.

## Security note

`KslD.sys` is a first-party Microsoft-signed driver. Access to `\\.\KslD` and its `AllowedProcessName` configuration requires local administrator elevation. Under MSRC servicing criteria, administrator-to-kernel is not a security boundary. This project is provided for research, reverse engineering and defensive analysis.

## Contributing

Issues and pull requests are welcome. MIT licensed, see [**LICENSE**](LICENSE).
