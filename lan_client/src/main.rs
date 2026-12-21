use std::{
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    thread,
    time::{Duration, Instant},
};

use poor_dma_client::{
    MemoryClient, ReadSpan, ReadTarget,
    cli::{self, Command},
    output,
};

const RED: &str = "";
const GREEN: &str = "";
const CYAN: &str = "";
const RESET: &str = "";
const DISCOVERY_ROUND: Duration = Duration::from_secs(1);

fn main() {
    if let Err(error) = run() {
        eprintln!("{RED}[-] ERROR{RESET}");
        eprintln!("    Message       : {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let (direct, one_shot) = parse_startup_args()?;

    if one_shot.first().is_some_and(|arg| arg.eq_ignore_ascii_case("help")) {
        print_help();
        return Ok(());
    }

    print_disconnected("searching for server");
    let mut client = connect_loop(direct)?;

    if !one_shot.is_empty() {
        if one_shot[0].eq_ignore_ascii_case("poll") {
            run_poll(&mut client, &one_shot)?;
        } else {
            execute(&mut client, &one_shot)?;
        }
        return Ok(());
    }

    println!("Commands run locally over LAN physical reads. Type help or exit.");
    let stdin = io::stdin();
    loop {
        print!("poor-dma> ");
        io::stdout()
            .flush()
            .map_err(|error| format!("flush prompt: {error}"))?;
        let mut line = String::new();
        if stdin
            .read_line(&mut line)
            .map_err(|error| format!("read command: {error}"))?
            == 0
        {
            println!();
            break;
        }

        let args = split_command_line(line.trim())?;
        if args.is_empty() {
            continue;
        }
        if args[0].eq_ignore_ascii_case("exit") || args[0].eq_ignore_ascii_case("quit") {
            break;
        }
        if args[0].eq_ignore_ascii_case("help") {
            print_help();
            continue;
        }

        let result = if args[0].eq_ignore_ascii_case("poll") {
            run_poll(&mut client, &args)
        } else {
            execute(&mut client, &args)
        };
        if let Err(error) = result {
            if client.is_usable() {
                eprintln!("{RED}[-] RESPONSE{RESET}");
                eprintln!("    Status        : ERROR");
                eprintln!("    Message       : {error}");
                continue;
            }
            print_disconnected(&error);
            client = connect_loop(direct)?;
            println!("{CYAN}[i] RECONNECT{RESET}");
            println!("    Status        : RESTORED");
            println!("    Retry         : previous command was not retried");
        }
    }
    Ok(())
}

fn parse_startup_args() -> Result<(Option<SocketAddr>, Vec<String>), String> {
    let mut args = std::env::args().skip(1).collect::<Vec<_>>();
    let direct = if args.first().is_some_and(|arg| arg == "--server") {
        if args.len() < 2 {
            return Err("--server requires an IPv4 address or address:port".to_string());
        }
        let value = args.remove(1);
        args.remove(0);
        Some(parse_server_address(&value)?)
    } else {
        None
    };
    Ok((direct, args))
}

fn parse_server_address(value: &str) -> Result<SocketAddr, String> {
    if let Ok(address) = value.parse::<SocketAddr>() {
        return Ok(address);
    }
    let ip = value
        .parse::<IpAddr>()
        .map_err(|_| format!("invalid server address: {value}"))?;
    Ok(SocketAddr::new(ip, poor_dma_client::lan_protocol::TCP_PORT))
}

fn connect_loop(direct: Option<SocketAddr>) -> Result<MemoryClient, String> {
    loop {
        let result = match direct {
            Some(address) => MemoryClient::connect(address),
            None => MemoryClient::connect_discovered(),
        };
        match result {
            Ok(client) => {
                println!("\r{GREEN}[+] CONNECTION{RESET}                                      ");
                println!("    Status        : CONNECTED");
                println!("    Server        : {}", client.peer());
                println!("    Transport     : persistent TCP");
                println!("    Target build  : {}", client.info().build);
                return Ok(client);
            }
            Err(error) => {
                if error.starts_with("unsupported target Windows build") {
                    return Err(error);
                }
                print!("\r{RED}[-] CONNECTION{RESET} status=DISCONNECTED reason={error:<60}");
                let _ = io::stdout().flush();
                thread::sleep(DISCOVERY_ROUND);
            }
        }
    }
}

struct Executed {
    text: String,
    data: Vec<u8>,
}

fn execute(client: &mut MemoryClient, args: &[String]) -> Result<(), String> {
    println!("{CYAN}[>] REQUEST{RESET}");
    println!("    Command       : {}", args.join(" "));
    let started = Instant::now();
    let command = cli::parse(args)?;
    let executed = dispatch(client, command)?;
    let latency = started.elapsed();
    println!("{GREEN}[+] RESPONSE{RESET}");
    println!("    Status        : OK");
    println!(
        "    RTT           : {:.3} ms",
        latency.as_secs_f64() * 1_000.0
    );
    println!("    Data bytes    : {}", executed.data.len());
    if !executed.text.is_empty() {
        println!();
        println!("{}", executed.text);
    }
    print_data(&executed.data);
    Ok(())
}

fn dispatch(client: &mut MemoryClient, command: Command) -> Result<Executed, String> {
    match command {
        Command::InspectSystem => {
            let system = client.inspect_system()?;
            Ok(Executed {
                text: output::format_process(&system, None),
                data: Vec::new(),
            })
        }
        Command::ListProcesses => {
            let processes = client.list_processes()?;
            Ok(Executed {
                text: output::format_processes(&processes),
                data: Vec::new(),
            })
        }
        Command::Modules { selector } => {
            let resolved = client.resolve_process(&selector)?;
            Ok(Executed {
                text: output::format_process_modules(
                    &resolved.process,
                    resolved.dtb,
                    &resolved.modules,
                ),
                data: Vec::new(),
            })
        }
        Command::ProcessBase { selector } => {
            let resolved = client.resolve_process(&selector)?;
            let main = resolved
                .modules
                .first()
                .ok_or_else(|| "validated loader list is empty".to_string())?;
            Ok(Executed {
                text: output::format_process_modules(&resolved.process, resolved.dtb, [main]),
                data: Vec::new(),
            })
        }
        Command::ProcessModule {
            selector,
            module_name,
        } => {
            let resolved = client.resolve_process(&selector)?;
            let matches = resolved
                .modules
                .iter()
                .filter(|module| module.name.eq_ignore_ascii_case(&module_name))
                .collect::<Vec<_>>();
            if matches.is_empty() {
                return Err(format!(
                    "module {module_name:?} not found in {}",
                    resolved.process.image_name
                ));
            }
            Ok(Executed {
                text: output::format_process_modules(&resolved.process, resolved.dtb, matches),
                data: Vec::new(),
            })
        }
        Command::FixCr3 { selector } => {
            let resolved = client.fix_cr3(&selector)?;
            Ok(Executed {
                text: output::format_process_modules(
                    &resolved.process,
                    resolved.dtb,
                    &resolved.modules,
                ),
                data: Vec::new(),
            })
        }
        Command::ReadKernel { va, size } => {
            let (text, data) = client.read_kernel_traced(va, size)?;
            Ok(Executed { text, data })
        }
        Command::ReadProcess { selector, va, size } => {
            let (text, data) = client.read_virtual_traced(Some(&selector), va, size)?;
            Ok(Executed { text, data })
        }
        Command::ReadVirtual { selector, va, size } => {
            let (text, data) = client.read_virtual_traced(selector.as_ref(), va, size)?;
            Ok(Executed { text, data })
        }
    }
}

fn run_poll(client: &mut MemoryClient, args: &[String]) -> Result<(), String> {
    if args.len() < 2 {
        return Err(
            "usage: poll [--count N] <process> <va> [size], or poll [--count N] <kernel-va> [size]"
                .to_string(),
        );
    }

    let mut command_index = 1usize;
    let mut frame_limit = None;
    if args.get(command_index).is_some_and(|arg| arg == "--count") {
        let count = args
            .get(command_index + 1)
            .ok_or_else(|| "--count requires a positive frame count".to_string())?
            .parse::<u64>()
            .map_err(|_| "--count requires a positive frame count".to_string())?;
        if count == 0 {
            return Err("--count requires a positive frame count".to_string());
        }
        frame_limit = Some(count);
        command_index += 2;
    }
    let command = args
        .get(command_index..)
        .filter(|command| !command.is_empty())
        .ok_or_else(|| "poll requires a memory-read command".to_string())?;
    let (target, span) = parse_typed_read(command)?;

    println!("{CYAN}[i] POLL WARMUP{RESET}");
    println!("    Command       : {}", command.join(" "));
    println!("    Target        : {target}");
    let warmup_data = match client.read_scatter(&target, &[span]) {
        Ok(buffers) => single_buffer(buffers)?,
        Err(error) => {
            eprintln!("{RED}[-] POLL{RESET}");
            eprintln!("    Status        : ERROR");
            eprintln!("    Message       : {error}");
            if !client.is_usable() {
                return Err(error);
            }
            return Ok(());
        }
    };

    println!("{GREEN}[+] POLL{RESET}");
    println!("    Status        : ACTIVE");
    println!("    Mode          : maximum sequential typed reads");
    println!("    Bytes/read    : {}", warmup_data.len());
    println!("    Stop          : Ctrl+C");

    let started = Instant::now();
    let mut completed = 0u64;
    let mut rtt_total = Duration::ZERO;
    let mut rtt_min = Duration::MAX;
    let mut rtt_max = Duration::ZERO;
    let mut next_display = started;

    loop {
        if frame_limit.is_some_and(|limit| completed >= limit) {
            break;
        }
        let request_started = Instant::now();
        let result = client.read_scatter(&target, &[span]);
        let finished = Instant::now();
        let data = match result {
            Ok(buffers) => match single_buffer(buffers) {
                Ok(data) => data,
                Err(error) => {
                    eprintln!("\n{RED}[-] POLL{RESET}");
                    eprintln!("    Status        : ERROR");
                    eprintln!("    Message       : {error}");
                    break;
                }
            },
            Err(error) => {
                eprintln!("\n{RED}[-] POLL{RESET}");
                eprintln!("    Status        : ERROR");
                eprintln!("    Message       : {error}");
                if !client.is_usable() {
                    return Err(error);
                }
                break;
            }
        };

        let rtt = finished.duration_since(request_started);
        rtt_total += rtt;
        rtt_min = rtt_min.min(rtt);
        rtt_max = rtt_max.max(rtt);
        completed += 1;

        if finished >= next_display {
            let elapsed = finished
                .duration_since(started)
                .as_secs_f64()
                .max(f64::EPSILON);
            let reads_per_second = completed as f64 / elapsed;
            let average_ms = rtt_total.as_secs_f64() * 1_000.0 / completed as f64;
            print!(
                "\r{GREEN}[+] POLL{RESET} rate={reads_per_second:>9.2} read/s rtt current={:>7.3} avg={average_ms:>7.3} min={:>7.3} max={:>7.3} ms value={}      ",
                rtt.as_secs_f64() * 1_000.0,
                rtt_min.as_secs_f64() * 1_000.0,
                rtt_max.as_secs_f64() * 1_000.0,
                format_poll_value(&data)
            );
            io::stdout()
                .flush()
                .map_err(|error| format!("flush poll status: {error}"))?;
            next_display = finished + Duration::from_millis(250);
        }
    }

    if completed != 0 {
        let elapsed = started.elapsed().as_secs_f64().max(f64::EPSILON);
        println!("\n[+] POLL COMPLETE");
        println!("    Reads         : {completed}");
        println!(
            "    Average rate  : {:.2} read/s",
            completed as f64 / elapsed
        );
        println!(
            "    Average RTT   : {:.3} ms",
            rtt_total.as_secs_f64() * 1_000.0 / completed as f64
        );
    }
    Ok(())
}

fn single_buffer(buffers: Vec<Vec<u8>>) -> Result<Vec<u8>, String> {
    if buffers.len() != 1 {
        return Err(format!(
            "expected one result buffer, received {}",
            buffers.len()
        ));
    }
    Ok(buffers.into_iter().next().unwrap())
}

fn parse_typed_read(args: &[String]) -> Result<(ReadTarget, ReadSpan), String> {
    let (target, address, size) = match args {
        [command, address] if command.eq_ignore_ascii_case("read-kernel") => {
            (ReadTarget::Kernel, parse_number(address, "address")?, 8)
        }
        [command, address, size] if command.eq_ignore_ascii_case("read-kernel") => (
            ReadTarget::Kernel,
            parse_number(address, "address")?,
            parse_read_size(size)?,
        ),
        [command, process, address] if command.eq_ignore_ascii_case("read-process") => (
            parse_read_target(process)?,
            parse_number(address, "address")?,
            8,
        ),
        [command, process, address, size] if command.eq_ignore_ascii_case("read-process") => (
            parse_read_target(process)?,
            parse_number(address, "address")?,
            parse_read_size(size)?,
        ),
        [address] => (ReadTarget::Kernel, parse_number(address, "address")?, 8),
        [first, second] => match parse_number(first, "address") {
            Ok(address) => (ReadTarget::Kernel, address, parse_read_size(second)?),
            Err(_) => (
                parse_read_target(first)?,
                parse_number(second, "address")?,
                8,
            ),
        },
        [process, address, size] => (
            parse_read_target(process)?,
            parse_number(address, "address")?,
            parse_read_size(size)?,
        ),
        _ => return Err("poll requires one valid memory-read command".to_string()),
    };
    Ok((target, ReadSpan::new(address, size)?))
}

fn parse_read_target(value: &str) -> Result<ReadTarget, String> {
    if let Some(pid) = value.strip_prefix("pid:") {
        return ReadTarget::process_pid(
            pid.parse::<u32>()
                .map_err(|_| format!("invalid PID selector: {value}"))?,
        );
    }
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return ReadTarget::process_pid(
            value
                .parse::<u32>()
                .map_err(|_| format!("invalid PID selector: {value}"))?,
        );
    }
    ReadTarget::process_name(value)
}

fn parse_read_size(value: &str) -> Result<usize, String> {
    usize::try_from(parse_number(value, "size")?)
        .map_err(|_| format!("size does not fit usize: {value}"))
}

fn parse_number(value: &str, name: &str) -> Result<u64, String> {
    let normalized = value.replace('_', "");
    normalized
        .strip_prefix("0x")
        .or_else(|| normalized.strip_prefix("0X"))
        .map_or_else(
            || normalized.parse::<u64>(),
            |hex| u64::from_str_radix(hex, 16),
        )
        .map_err(|_| format!("invalid {name}: {value}"))
}

fn format_poll_value(data: &[u8]) -> String {
    if data.len() <= 8 {
        let mut little_endian = [0u8; 8];
        little_endian[..data.len()].copy_from_slice(data);
        return format!("0x{:X}", u64::from_le_bytes(little_endian));
    }
    let mut value = String::new();
    for byte in data.iter().take(8) {
        use std::fmt::Write as _;
        write!(value, "{byte:02X}").expect("writing to String cannot fail");
    }
    if data.len() > 8 {
        value.push_str("...");
    }
    value
}

fn print_data(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    println!("[+] DATA");
    println!("    Bytes         : {}", data.len());
    if data.len() <= 8 {
        let mut little_endian = [0u8; 8];
        little_endian[..data.len()].copy_from_slice(data);
        println!(
            "    Value (LE)    : 0x{:X}",
            u64::from_le_bytes(little_endian)
        );
    }
    println!("    HEX DUMP");
    for (line_number, line) in data.chunks(16).enumerate() {
        print!("    {:08X} :", line_number * 16);
        for byte in line {
            print!(" {byte:02X}");
        }
        println!();
    }
}

fn split_command_line(line: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut escaped = false;

    for character in line.chars() {
        if escaped {
            current.push(character);
            escaped = false;
            continue;
        }
        if character == '\\' && quote == Some('"') {
            escaped = true;
            continue;
        }
        if matches!(character, '\'' | '"') {
            if quote == Some(character) {
                quote = None;
            } else if quote.is_none() {
                quote = Some(character);
            } else {
                current.push(character);
            }
            continue;
        }
        if character.is_whitespace() && quote.is_none() {
            if !current.is_empty() {
                args.push(std::mem::take(&mut current));
            }
        } else {
            current.push(character);
        }
    }
    if escaped || quote.is_some() {
        return Err("unterminated quote or escape in command".to_string());
    }
    if !current.is_empty() {
        args.push(current);
    }
    Ok(args)
}

fn print_disconnected(reason: &str) {
    println!("{RED}[-] CONNECTION{RESET}");
    println!("    Status        : DISCONNECTED");
    println!("    Reason        : {reason}");
}

fn print_help() {
    println!("  <process>                     main image base");
    println!("  <process> <module>            named module base");
    println!("  <process> all                 all module bases");
    println!("  <kernel-va> [size]            kernel virtual read");
    println!("  <process> <va> [size]         process/kernel virtual read");
    println!("  system | processes | modules <process> | fixcr3 <process>");
    println!("  poll [--count N] <read-command>");
    println!("      example: poll --count 1000 notepad.exe 0x7FF700000000 8");
    println!("  exit | quit");
}
