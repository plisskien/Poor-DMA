use crate::{
    lan_protocol::ServerInfo,
    memory::{PFN_MASK, PhysicalReader, VirtualMemory, checked_field},
    offsets::Offsets,
};

#[derive(Clone, Copy, Debug)]
pub struct KernelIdentity {
    pub base: u64,
    pub size: u64,
    pub mm_get_virtual_for_physical: u64,
    pub system_eprocess: u64,
}

impl KernelIdentity {
    pub fn from_info(info: &ServerInfo) -> Self {
        Self {
            base: info.kernel_base,
            size: info.kernel_size,
            mm_get_virtual_for_physical: info.mm_get_virtual_for_physical,
            system_eprocess: info.system_eprocess,
        }
    }
}

pub fn resolve_system_dtb(
    reader: &dyn PhysicalReader,
    candidate_dtb: u64,
    ram_size: u64,
    system_eprocess: u64,
    offsets: Offsets,
) -> Result<u64, String> {
    let dtb = candidate_dtb & PFN_MASK;
    if dtb == 0 || dtb >= ram_size {
        return Err(format!(
            "System DirectoryTableBase is outside physical RAM: DTB=0x{dtb:X}, RAM=0x{ram_size:X}"
        ));
    }

    let memory = VirtualMemory::new(reader, dtb)?;
    let pid = memory.read_u64(checked_field(
        system_eprocess,
        offsets.eprocess_unique_process_id,
        "System.EPROCESS.UniqueProcessId",
    )?)?;
    let image = memory.read(
        checked_field(
            system_eprocess,
            offsets.eprocess_image_file_name,
            "System.EPROCESS.ImageFileName",
        )?,
        6,
    )?;
    if pid != 4 || !image.starts_with(b"System") {
        return Err(format!(
            "System DTB 0x{dtb:X} failed identity validation: PID=0x{pid:X}, image={image:02X?}"
        ));
    }
    Ok(dtb)
}
