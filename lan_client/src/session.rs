use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use crate::{
    lan_protocol::{ReadSpan, ServerInfo},
    memory::{
        PhysicalReader, TranslationCache, VirtualMemory, checked_field, is_kernel_address,
        is_user_address,
    },
    offsets::{Offsets, profile_for_build},
    output,
    windows::{
        kernel::{KernelIdentity, resolve_system_dtb},
        loader::{ModuleInfo, enumerate_modules, enumerate_modules_via_pfn},
        process::{ProcessInfo, ProcessSelector, ambiguous, enumerate_processes, find_processes},
    },
};

const CACHE_VALIDATION_INTERVAL: Duration = Duration::from_secs(1);
const IMAGE_FILE_NAME_LENGTH: usize = 15;

#[derive(Clone)]
pub struct ResolvedProcess {
    pub process: ProcessInfo,
    pub dtb: u64,
    pub modules: Vec<ModuleInfo>,
}

struct CachedProcess {
    resolved: ResolvedProcess,
    last_validation: Instant,
}

pub struct SessionState {
    info: ServerInfo,
    offsets: Offsets,
    kernel: KernelIdentity,
    system_dtb: Option<u64>,
    process_cache: HashMap<String, CachedProcess>,
    translation_caches: HashMap<u64, TranslationCache>,
    kernel_translation_cache: TranslationCache,
    kernel_cache_started: Instant,
}

impl SessionState {
    pub fn new(info: ServerInfo) -> Result<Self, String> {
        let offsets = profile_for_build(info.build)?;
        Ok(Self {
            info,
            offsets,
            kernel: KernelIdentity::from_info(&info),
            system_dtb: None,
            process_cache: HashMap::new(),
            translation_caches: HashMap::new(),
            kernel_translation_cache: TranslationCache::default(),
            kernel_cache_started: Instant::now(),
        })
    }

    pub fn system_dtb(&mut self, reader: &dyn PhysicalReader) -> Result<u64, String> {
        if let Some(dtb) = self.system_dtb {
            return Ok(dtb);
        }
        let dtb = resolve_system_dtb(
            reader,
            self.info.system_dtb,
            self.info.ram_size,
            self.kernel.system_eprocess,
            self.offsets,
        )?;
        println!("[+] Kernel DTB    : 0x{dtb:016X}");
        self.system_dtb = Some(dtb);
        Ok(dtb)
    }

    pub fn discover_processes(
        &mut self,
        reader: &dyn PhysicalReader,
    ) -> Result<Vec<ProcessInfo>, String> {
        let kernel_dtb = self.system_dtb(reader)?;
        enumerate_processes(
            reader,
            kernel_dtb,
            self.kernel.system_eprocess,
            self.kernel.base,
            self.kernel.size,
            self.offsets,
        )
    }

    pub fn read_scatter(
        &mut self,
        reader: &dyn PhysicalReader,
        selector: Option<&ProcessSelector>,
        spans: &[ReadSpan],
    ) -> Result<Vec<Vec<u8>>, String> {
        let require_kernel = selector.is_none();
        let mut results = Vec::with_capacity(spans.len());

        let fast = match selector {
            Some(selector) if spans.iter().all(|span| is_user_address(span.address)) => {
                let resolved = self.resolve_process(reader, selector)?;
                let cache = self
                    .translation_caches
                    .entry(resolved.dtb)
                    .or_default()
                    .clone();
                Some((resolved.dtb, cache))
            }
            _ => None,
        };
        for span in spans {
            let size = span.size as usize;
            if let Some((dtb, cache)) = &fast
                && let Ok(memory) = VirtualMemory::new_cached(reader, *dtb, cache.clone())
                && let Ok(data) = memory.read(span.address, size)
            {
                results.push(data);
                continue;
            }
            let (_, data) =
                self.read_virtual(reader, selector, span.address, size, require_kernel, true)?;
            results.push(data);
        }
        Ok(results)
    }

    pub fn fix_cr3(
        &mut self,
        reader: &dyn PhysicalReader,
        selector: &ProcessSelector,
    ) -> Result<ResolvedProcess, String> {
        let (matches, system_dtb) = self.find_selected_process(reader, selector)?;
        let (process, dtb, modules) =
            self.resolve_first_usable(reader, selector, matches, system_dtb, true)?;
        let resolved = ResolvedProcess {
            process,
            dtb,
            modules,
        };
        self.cache_resolved(selector, resolved.clone());
        Ok(resolved)
    }

    fn find_selected_process(
        &mut self,
        reader: &dyn PhysicalReader,
        selector: &ProcessSelector,
    ) -> Result<(Vec<ProcessInfo>, u64), String> {
        let processes = self.discover_processes(reader)?;
        let system_dtb = processes
            .first()
            .ok_or_else(|| "validated process list is empty".to_string())?
            .kernel_dtb;
        let matches = find_processes(&processes, selector);
        if matches.is_empty() {
            return Err(format!("process not found: {selector:?}"));
        }
        Ok((matches, system_dtb))
    }

    fn resolve_first_usable(
        &self,
        reader: &dyn PhysicalReader,
        selector: &ProcessSelector,
        matches: Vec<ProcessInfo>,
        system_dtb: u64,
        via_pfn: bool,
    ) -> Result<(ProcessInfo, u64, Vec<ModuleInfo>), String> {
        let single = matches.len() == 1;
        let mut usable = Vec::new();
        let mut failures = Vec::new();
        for process in matches {
            let enumerate = if via_pfn {
                enumerate_modules_via_pfn
            } else {
                enumerate_modules
            };
            match enumerate(
                reader,
                &process,
                system_dtb,
                self.info.ram_size,
                self.kernel.mm_get_virtual_for_physical,
                self.offsets,
            ) {
                Ok((dtb, modules)) => usable.push((process, dtb, modules)),
                Err(error) => failures.push((process.pid, error)),
            }
        }

        match usable.len() {
            1 => Ok(usable.pop().expect("exactly one")),
            0 => {
                let (_, first) = failures
                    .into_iter()
                    .next()
                    .ok_or_else(|| format!("process not found: {selector:?}"))?;
                if single {
                    Err(first)
                } else {
                    Err(format!(
                        "no process matching {selector:?} has a resolvable address space; the \
                         first said: {first}"
                    ))
                }
            }
            _ => Err(ambiguous(
                &usable
                    .into_iter()
                    .map(|(process, _, _)| process)
                    .collect::<Vec<_>>(),
            )),
        }
    }

    pub fn resolve_process(
        &mut self,
        reader: &dyn PhysicalReader,
        selector: &ProcessSelector,
    ) -> Result<ResolvedProcess, String> {
        let cache_key = selector_key(selector);
        if let Some(cached) = self.process_cache.get(&cache_key) {
            if cached.last_validation.elapsed() < CACHE_VALIDATION_INTERVAL {
                return Ok(cached.resolved.clone());
            }
            let resolved = cached.resolved.clone();
            if self.validate_cached_process(reader, &resolved).is_ok() {
                self.translation_caches.remove(&resolved.dtb);
                if let Some(cached) = self.process_cache.get_mut(&cache_key) {
                    cached.last_validation = Instant::now();
                }
                return Ok(resolved);
            }
            self.translation_caches.remove(&resolved.dtb);
            self.process_cache.remove(&cache_key);
        }

        let (matches, system_dtb) = self.find_selected_process(reader, selector)?;
        let (process, dtb, modules) =
            self.resolve_first_usable(reader, selector, matches, system_dtb, false)?;
        let resolved = ResolvedProcess {
            process,
            dtb,
            modules,
        };
        self.cache_resolved(selector, resolved.clone());
        Ok(resolved)
    }

    fn cache_resolved(&mut self, selector: &ProcessSelector, resolved: ResolvedProcess) {
        let previous = self.process_cache.insert(
            selector_key(selector),
            CachedProcess {
                resolved,
                last_validation: Instant::now(),
            },
        );
        if let Some(previous) = previous {
            self.translation_caches.remove(&previous.resolved.dtb);
        }
    }

    fn validate_cached_process(
        &self,
        reader: &dyn PhysicalReader,
        resolved: &ResolvedProcess,
    ) -> Result<(), String> {
        let kernel_dtb = self
            .system_dtb
            .ok_or_else(|| "system DTB is not resolved".to_string())?;
        let kernel_memory = VirtualMemory::new(reader, kernel_dtb)?;
        let pid = kernel_memory.read_u64(checked_field(
            resolved.process.eprocess,
            self.offsets.eprocess_unique_process_id,
            "EPROCESS.UniqueProcessId",
        )?)?;
        if pid != u64::from(resolved.process.pid) {
            return Err("cached EPROCESS PID changed".to_string());
        }
        let image_bytes = kernel_memory.read(
            checked_field(
                resolved.process.eprocess,
                self.offsets.eprocess_image_file_name,
                "EPROCESS.ImageFileName",
            )?,
            IMAGE_FILE_NAME_LENGTH,
        )?;
        let end = image_bytes
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(image_bytes.len());
        if !String::from_utf8_lossy(&image_bytes[..end])
            .eq_ignore_ascii_case(&resolved.process.image_name)
        {
            return Err("cached EPROCESS image name changed".to_string());
        }

        let main = resolved
            .modules
            .first()
            .ok_or_else(|| "cached loader list is empty".to_string())?;
        let process_memory = VirtualMemory::new(reader, resolved.dtb)?;
        let image_base = process_memory.read_u64(checked_field(
            resolved.process.peb,
            self.offsets.peb_image_base_address,
            "cached PEB.ImageBaseAddress",
        )?)?;
        if image_base != main.base {
            return Err(format!(
                "cached PEB image base changed: 0x{image_base:X} != 0x{:X}",
                main.base
            ));
        }
        let ldr = process_memory.read_u64(checked_field(
            resolved.process.peb,
            self.offsets.peb_ldr,
            "cached PEB.Ldr",
        )?)?;
        if !is_user_address(ldr) {
            return Err(format!("cached PEB contains invalid Ldr 0x{ldr:X}"));
        }
        let initialized = process_memory.read_u8(checked_field(
            ldr,
            self.offsets.peb_ldr_initialized,
            "cached PEB_LDR_DATA.Initialized",
        )?)?;
        if initialized == 0 {
            return Err("cached PEB_LDR_DATA is not initialized".to_string());
        }
        Ok(())
    }

    pub fn read_virtual(
        &mut self,
        reader: &dyn PhysicalReader,
        selector: Option<&ProcessSelector>,
        va: u64,
        size: usize,
        require_kernel: bool,
        compact: bool,
    ) -> Result<(String, Vec<u8>), String> {
        let end = va
            .checked_add(size.saturating_sub(1) as u64)
            .ok_or_else(|| "virtual-address range overflow".to_string())?;

        if is_kernel_address(va) && is_kernel_address(end) {
            let kernel_dtb = self.system_dtb(reader)?;
            if self.kernel_cache_started.elapsed() >= CACHE_VALIDATION_INTERVAL {
                self.kernel_translation_cache.clear();
                self.kernel_cache_started = Instant::now();
            }
            let memory = VirtualMemory::new_cached(
                reader,
                kernel_dtb,
                self.kernel_translation_cache.clone(),
            )?;
            let data = memory.read(va, size)?;
            return Ok((
                if compact {
                    String::new()
                } else {
                    output::format_read(
                        "KERNEL",
                        va,
                        end,
                        size,
                        kernel_dtb,
                        None,
                        Some("validated System DTB"),
                    )
                },
                data,
            ));
        }
        if require_kernel {
            return Err(format!(
                "address range 0x{va:X}-0x{end:X} is not a canonical x64 kernel range"
            ));
        }

        if is_user_address(va) && is_user_address(end) {
            let selector = selector.ok_or_else(|| {
                "user virtual address requires process context: use <process> <va> [size]"
                    .to_string()
            })?;
            let resolved = self.resolve_process(reader, selector)?;
            let translation_cache = self
                .translation_caches
                .entry(resolved.dtb)
                .or_default()
                .clone();
            let memory = VirtualMemory::new_cached(reader, resolved.dtb, translation_cache.clone())?;
            match memory.read(va, size) {
                Ok(data) => Ok((
                    if compact {
                        String::new()
                    } else {
                        output::format_read(
                            "USER",
                            va,
                            end,
                            size,
                            resolved.dtb,
                            Some(&resolved.process),
                            Some("validated process DTB"),
                        )
                    },
                    data,
                )),
                Err(first_error) => {
                    translation_cache.clear();
                    let retry_memory =
                        VirtualMemory::new_cached(reader, resolved.dtb, translation_cache)?;
                    if let Ok(data) = retry_memory.read(va, size) {
                        return Ok((
                            if compact {
                                String::new()
                            } else {
                                output::format_read(
                                    "USER",
                                    va,
                                    end,
                                    size,
                                    resolved.dtb,
                                    Some(&resolved.process),
                                    Some("validated process DTB; translation cache refreshed"),
                                )
                            },
                            data,
                        ));
                    }
                    if self.validate_cached_process(reader, &resolved).is_ok() {
                        return Err(first_error);
                    }
                    self.process_cache.remove(&selector_key(selector));
                    let refreshed = self.resolve_process(reader, selector)?;
                    let memory = VirtualMemory::new(reader, refreshed.dtb)?;
                    let data = memory.read(va, size).map_err(|second_error| {
                        format!(
                            "read failed before and after process refresh: {first_error}; {second_error}"
                        )
                    })?;
                    Ok((
                        if compact {
                            String::new()
                        } else {
                            output::format_read(
                                "USER",
                                va,
                                end,
                                size,
                                refreshed.dtb,
                                Some(&refreshed.process),
                                Some("refreshed validated process DTB"),
                            )
                        },
                        data,
                    ))
                }
            }
        } else {
            Err(format!(
                "VA range 0x{va:X}-0x{end:X} is noncanonical, below minimum user VA, or crosses user/kernel ranges"
            ))
        }
    }
}

fn selector_key(selector: &ProcessSelector) -> String {
    match selector {
        ProcessSelector::Pid(pid) => format!("pid:{pid}"),
        ProcessSelector::Name(name) => format!("name:{}", name.to_ascii_lowercase()),
    }
}
