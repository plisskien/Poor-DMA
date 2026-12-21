mod bootstrap;
mod driver;
mod drop_driver;
mod privilege;
mod server;

use driver::{KSLD_PROTOCOL_VERSION, Ksld};
use drop_driver::{replace_driver, set_allowed_process, start_service, stop_service};
use privilege::{enable_debug_privilege, require_administrator};

fn main() {
    if std::env::args().len() > 1 {
        eprintln!("[-] ERROR");
        eprintln!("    Message       : poor_dma_server takes no arguments");
        eprintln!("    Hint          : all inspection commands run on poor_dma_client");
        std::process::exit(2);
    }

    println!("[+] STARTUP");
    require_administrator().unwrap_or_else(|error| fatal(error));
    println!("    Administrator : elevated");

    stop_service("KslD").unwrap_or_else(|error| fatal(error));
    println!("    Service       : KslD stopped");

    replace_driver().unwrap_or_else(|error| fatal(error));
    println!("    Driver        : Dropped into System32\\drivers\\wd\\KslD.sys");

    set_allowed_process("KslD").unwrap_or_else(|error| fatal(error));
    println!("    Registry      : AllowedProcessName updated");

    start_service("KslD").unwrap_or_else(|error| fatal(error));
    println!("    Service       : KslD started");

    enable_debug_privilege().unwrap_or_else(|error| fatal(error));
    println!("    Privilege     : SeDebugPrivilege enabled");

    let driver = Ksld::open().unwrap_or_else(|error| {
        eprintln!("[-] ERROR");
        eprintln!("    Operation     : open \\\\.\\KslD");
        eprintln!("    GetLastError  : {error}");
        eprintln!("    Hint          : ensure KslD service is installed and running");
        std::process::exit(1);
    });
    println!("    Driver        : \\\\.\\KslD opened");

    let driver_version = driver.get_version().unwrap_or_else(|error| fatal(error));
    if driver_version != KSLD_PROTOCOL_VERSION {
        fatal(format!(
            "unsupported KslD protocol 0x{driver_version:X}, expected 0x{KSLD_PROTOCOL_VERSION:X}"
        ));
    }
    println!("    Protocol      : KslD 0x{driver_version:X} accepted");

    let info = bootstrap::collect(&driver).unwrap_or_else(|error| fatal(error));
    println!("    Windows build : {}", info.build);
    println!("    CPU CR3       : 0x{:016X}", info.cr3);
    println!("    Physical RAM  : 0x{:016X}", info.ram_size);
    println!("    Kernel base   : 0x{:016X}", info.kernel_base);
    println!("    System EPROCESS: 0x{:016X}", info.system_eprocess);
    println!("    Kernel DTB    : 0x{:016X}", info.system_dtb);

    server::run(driver, info).unwrap_or_else(|error| fatal(error));
}

fn fatal(error: impl std::fmt::Display) -> ! {
    eprintln!("[-] ERROR");
    eprintln!("    Message       : {error}");
    std::process::exit(1);
}
