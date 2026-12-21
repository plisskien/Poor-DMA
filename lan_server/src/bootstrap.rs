use std::{mem, ptr};

use winapi::{
    ctypes::c_void,
    shared::minwindef::{DWORD, FALSE, HMODULE},
    um::{
        errhandlingapi::GetLastError,
        libloaderapi::{DONT_RESOLVE_DLL_REFERENCES, FreeLibrary, GetProcAddress, LoadLibraryExW},
        psapi::EnumDeviceDrivers,
        sysinfoapi::GetSystemDirectoryW,
        winnt::{
            IMAGE_DOS_HEADER, IMAGE_DOS_SIGNATURE, IMAGE_NT_HEADERS64,
            IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_NT_SIGNATURE,
        },
    },
};

use poor_dma_server::lan_protocol::ServerInfo;

use crate::driver::Ksld;

// KPROCESS.DirectoryTableBase is 0x28 on every supported x64 build.
const KPROCESS_DIRECTORY_TABLE_BASE: u64 = 0x28;
const PFN_MASK: u64 = 0x0000_ffff_ffff_f000;

#[repr(C)]
struct RtlOsVersionInfoW {
    size: u32,
    major: u32,
    minor: u32,
    build: u32,
    platform_id: u32,
    service_pack: [u16; 128],
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlGetVersion(version: *mut RtlOsVersionInfoW) -> i32;
}

pub fn collect(driver: &Ksld) -> Result<ServerInfo, String> {
    let build = query_build()?;
    let cpu = driver.get_cpu_state()?;
    let kernel_base = get_kernel_base_addr()?;
    let (ps_initial_system_process, kernel_size) =
        get_kernel_export_address(kernel_base, b"PsInitialSystemProcess\0")?;
    let (mm_get_virtual_for_physical, _) =
        get_kernel_export_address(kernel_base, b"MmGetVirtualForPhysical\0")?;

    let bytes = driver.kernel_read(ps_initial_system_process, 8)?;
    let system_eprocess = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    if !is_kernel_address(system_eprocess) {
        return Err(format!(
            "PsInitialSystemProcess contained invalid pointer 0x{system_eprocess:X}"
        ));
    }

    let dtb_address = system_eprocess
        .checked_add(KPROCESS_DIRECTORY_TABLE_BASE)
        .ok_or_else(|| "System.DirectoryTableBase address overflow".to_string())?;
    let dtb_bytes = driver.kernel_read(dtb_address, 8)?;
    let system_dtb = u64::from_le_bytes(dtb_bytes[..8].try_into().unwrap()) & PFN_MASK;
    if system_dtb == 0 || system_dtb >= cpu.ram_size {
        return Err(format!(
            "System DirectoryTableBase is outside physical RAM: DTB=0x{system_dtb:X}, RAM=0x{:X}",
            cpu.ram_size
        ));
    }

    Ok(ServerInfo {
        build,
        cr3: cpu.cr3,
        ram_size: cpu.ram_size,
        kernel_base,
        kernel_size,
        ps_initial_system_process,
        mm_get_virtual_for_physical,
        system_eprocess,
        system_dtb,
    })
}

fn query_build() -> Result<u32, String> {
    let mut version: RtlOsVersionInfoW = unsafe { mem::zeroed() };
    version.size = mem::size_of::<RtlOsVersionInfoW>() as u32;
    let status = unsafe { RtlGetVersion(&mut version) };
    if status < 0 {
        return Err(format!("RtlGetVersion failed with NTSTATUS 0x{status:08X}"));
    }
    Ok(version.build)
}

fn is_kernel_address(va: u64) -> bool {
    let upper = va >> 48;
    va & (1 << 47) != 0 && upper == 0xffff
}

fn get_kernel_base_addr() -> Result<u64, String> {
    let mut drivers: [*mut c_void; 1024] = [ptr::null_mut(); 1024];
    let capacity = mem::size_of_val(&drivers);
    let mut bytes_needed: DWORD = 0;
    let ok =
        unsafe { EnumDeviceDrivers(drivers.as_mut_ptr(), capacity as DWORD, &mut bytes_needed) };
    if ok == FALSE {
        return Err(format!(
            "EnumDeviceDrivers failed, GetLastError = {}",
            unsafe { GetLastError() }
        ));
    }
    if bytes_needed == 0 || bytes_needed as usize > capacity {
        return Err(format!(
            "EnumDeviceDrivers returned invalid required size {bytes_needed}"
        ));
    }

    let kernel_base = drivers[0] as usize as u64;
    if kernel_base == 0 {
        return Err(
            "EnumDeviceDrivers returned a null kernel base; SeDebugPrivilege must be enabled"
                .to_string(),
        );
    }
    Ok(kernel_base)
}

fn get_system_directory() -> Result<Vec<u16>, String> {
    let mut path = vec![0u16; 32_768];
    let length = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
    if length == 0 {
        return Err(format!(
            "GetSystemDirectoryW failed, GetLastError = {}",
            unsafe { GetLastError() }
        ));
    }
    if length >= path.len() {
        return Err("system-directory path exceeded buffer".to_string());
    }
    path.truncate(length);
    Ok(path)
}

fn get_kernel_export_address(kernel_base: u64, export_name: &[u8]) -> Result<(u64, u64), String> {
    if export_name.last() != Some(&0) {
        return Err("export name must be NUL-terminated".to_string());
    }

    let mut image_path = get_system_directory()?;
    image_path.extend("\\ntoskrnl.exe".encode_utf16());
    image_path.push(0);

    let image = unsafe {
        LoadLibraryExW(
            image_path.as_ptr(),
            ptr::null_mut(),
            DONT_RESOLVE_DLL_REFERENCES,
        )
    };
    if image.is_null() {
        return Err(format!(
            "LoadLibraryExW(ntoskrnl.exe) failed, GetLastError = {}",
            unsafe { GetLastError() }
        ));
    }

    let result = (|| {
        let image_size = get_local_image_size(image)?;
        let local_export = unsafe { GetProcAddress(image, export_name.as_ptr() as *const i8) };
        if local_export.is_null() {
            let name = String::from_utf8_lossy(&export_name[..export_name.len() - 1]);
            return Err(format!(
                "GetProcAddress({name}) failed, GetLastError = {}",
                unsafe { GetLastError() }
            ));
        }
        let rva = (local_export as usize as u64)
            .checked_sub(image as usize as u64)
            .ok_or_else(|| "kernel export address precedes local image base".to_string())?;
        let address = kernel_base
            .checked_add(rva)
            .ok_or_else(|| "rebased kernel export address overflow".to_string())?;
        Ok((address, image_size))
    })();

    unsafe { FreeLibrary(image) };
    result
}

fn get_local_image_size(image: HMODULE) -> Result<u64, String> {
    let dos = unsafe { &*(image as *const IMAGE_DOS_HEADER) };
    if dos.e_magic != IMAGE_DOS_SIGNATURE {
        return Err("local ntoskrnl image has invalid DOS signature".to_string());
    }

    let nt_offset = usize::try_from(dos.e_lfanew)
        .map_err(|_| "local ntoskrnl image has negative PE offset".to_string())?;
    let nt_address = (image as usize)
        .checked_add(nt_offset)
        .ok_or_else(|| "local ntoskrnl PE address overflow".to_string())?;
    let nt = unsafe { &*(nt_address as *const IMAGE_NT_HEADERS64) };
    if nt.Signature != IMAGE_NT_SIGNATURE
        || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC
    {
        return Err("local ntoskrnl image has invalid PE32+ headers".to_string());
    }

    let size = u64::from(nt.OptionalHeader.SizeOfImage);
    if size == 0 {
        return Err("local ntoskrnl image has zero SizeOfImage".to_string());
    }
    Ok(size)
}
