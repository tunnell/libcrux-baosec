use core::fmt::Write;
use std::hint::black_box;
use std::time::Instant;

use libcrux_curve25519::ecdh_api::EcdhArrayref;
use libcrux_curve25519::{DK_LEN, EK_LEN, SS_LEN, X25519};
use libcrux_ml_kem::mlkem768;

// Fixed randomness so the demo runs without an RNG dependency.
// Do not use fixed seeds in practice. black_box keeps the compiler from
// working with their values: they are read from memory at run time.
const SK_A: [u8; DK_LEN] = [
    0x10, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x51,
];
const PK_B: [u8; EK_LEN] = [
    0x0f, 0xaa, 0x68, 0x4e, 0xd2, 0x88, 0x67, 0xb9, 0x7f, 0x4a, 0x6a, 0x2d, 0xee, 0x5d, 0xf8, 0xce,
    0x97, 0x4e, 0x76, 0xb7, 0x01, 0x8e, 0x3f, 0x22, 0xa1, 0xc4, 0xcf, 0x26, 0x78, 0x57, 0x0f, 0x20,
];
const MLKEM_KEYGEN_SEED: [u8; libcrux_ml_kem::KEY_GENERATION_SEED_SIZE] =
    [0x33; libcrux_ml_kem::KEY_GENERATION_SEED_SIZE];
const MLKEM_ENCAPS_SEED: [u8; libcrux_ml_kem::SHARED_SECRET_SIZE] =
    [0x44; libcrux_ml_kem::SHARED_SECRET_SIZE];

/// X25519 ECDH between two parties.
fn ecdh_x25519(out: &mut impl Write) -> Option<[u8; SS_LEN]> {
    let start = Instant::now();
    let mut shared_a = [0u8; SS_LEN];
    X25519::derive_ecdh(&mut shared_a, black_box(&PK_B), black_box(&SK_A)).ok()?;
    lap(out, "X25519", start);

    Some(shared_a)
}

/// ML-KEM-768 keygen, encapsulation and decapsulation. Returns the shared secret of each side.
fn mlkem768(out: &mut impl Write) -> ([u8; 32], [u8; 32]) {
    let start = Instant::now();
    let key_pair = mlkem768::generate_key_pair(black_box(MLKEM_KEYGEN_SEED));
    let start = lap(out, "ML-KEM-768 keygen", start);
    let (ciphertext, ss_sender) =
        mlkem768::encapsulate(key_pair.public_key(), black_box(MLKEM_ENCAPS_SEED));
    let start = lap(out, "ML-KEM-768 encaps", start);
    let ss_receiver = mlkem768::decapsulate(key_pair.private_key(), &ciphertext);
    lap(out, "ML-KEM-768 decaps", start);

    (ss_sender, ss_receiver)
}

/// Writes the time since `start`, and returns a new start.
fn lap(out: &mut impl Write, name: &str, start: Instant) -> Instant {
    write!(out, "{name}: {:?}\r\n", start.elapsed()).unwrap();
    Instant::now()
}

fn report(out: &mut impl Write, name: &str, result: Option<[u8; 32]>) {
    match result {
        Some(ss) => {
            write!(out, "{name}: shared secret ").unwrap();
            write_bytes(out, ss);
            write!(out, "\r\n").unwrap();
        }
        None => {
            write!(out, "{name}: FAILED\r\n").unwrap();
        }
    }
}

fn write_bytes(out: &mut impl Write, ss: [u8; 32]) {
    for b in ss {
        write!(out, "{b:02x}").unwrap();
    }
}

fn run(out: &mut impl Write) -> (Option<[u8; 32]>, [u8; 32]) {
    let x25519 = ecdh_x25519(out);
    report(out, "X25519", x25519);
    let (ss_sender, ss_receiver) = mlkem768(out);
    report(out, "ML-KEM-768 encaps", Some(ss_sender));
    report(out, "ML-KEM-768 decaps", Some(ss_receiver));
    (x25519, ss_receiver)
}

#[cfg(not(target_os = "xous"))]
fn main() {
    struct Stdout;
    impl Write for Stdout {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            print!("{s}");
            Ok(())
        }
    }
    run(&mut Stdout);
}

/// On the badge: the screen shows the result at start, and the USB serial
/// port gets it again for each key pressed in a terminal there.
#[cfg(all(target_os = "xous", feature = "baosec"))]
fn main() {
    let xns = xous_names::XousNames::new().unwrap();
    let gfx = ux_api::service::gfx::Gfx::new(&xns).unwrap();
    let usb = usb_bao1x::UsbHid::new();
    loop {
        let mut out = String::from("\r\nlibcrux on Baochip-1x\r\n");
        let (x25519, mlkem768) = run(&mut out);
        let sram = sram_kib();
        if let Some((all, this)) = sram {
            write!(
                out,
                "SRAM: {all} of 2048 KiB in use, {this} KiB by this program\r\n"
            )
            .unwrap();
        }
        out.push_str("done\r\n");
        show(&gfx, &out, x25519, mlkem768, sram);
        send(&usb, &out);
        usb.serial_wait_ascii(None);
    }
}

/// ML-KEM-768's times and secret, then X25519's, then the SRAM in use, in
/// the small font. The times are taken from `out`.
#[cfg(all(target_os = "xous", feature = "baosec"))]
fn show(
    gfx: &ux_api::service::gfx::Gfx,
    out: &str,
    x25519: Option<[u8; 32]>,
    mlkem768: [u8; 32],
    sram: Option<(u32, u32)>,
) {
    use ux_api::minigfx::{Point, Rectangle, TextBounds, TextView};

    let screen = Rectangle::new(Point::new(0, 0), Point::new(127, 127));
    let mut view = TextView::new(
        ux_api::service::api::Gid::dummy(),
        TextBounds::BoundingBox(screen),
    );
    view.style = blitstr2::GlyphStyle::Small;
    view.margin = Point::new(1, 1);
    view.draw_border = false;
    let ms = |name: &str| {
        out.lines()
            .find_map(|line| {
                line.strip_prefix(name)?
                    .strip_prefix(": ")?
                    .strip_suffix("ms")
            })
            .unwrap_or("-")
    };
    let (keygen, encaps, decaps) = (
        ms("ML-KEM-768 keygen"),
        ms("ML-KEM-768 encaps"),
        ms("ML-KEM-768 decaps"),
    );
    write!(view, "KEM768 {keygen}/{encaps}/{decaps}ms\n").unwrap();
    write_bytes(&mut view, mlkem768);
    write!(view, "\nX25519 {}ms\n", ms("X25519")).unwrap();
    match x25519 {
        Some(ss) => write_bytes(&mut view, ss),
        None => write!(view, "FAILED").unwrap(),
    }
    if let Some((all, this)) = sram {
        write!(view, "\nSRAM {all}/2048K, this {this}K").unwrap();
    }
    gfx.clear().unwrap();
    gfx.draw_textview(&mut view).unwrap();
    gfx.flush().unwrap();
}

/// Output sent while no terminal is attached is lost: after a second
/// without a host, the rest is dropped.
#[cfg(all(target_os = "xous", feature = "baosec"))]
fn send(usb: &usb_bao1x::UsbHid, text: &str) {
    let mut rest = text.as_bytes();
    for _ in 0..100 {
        if rest.is_empty() {
            return;
        }
        let sent = usb.serial_send(rest).unwrap();
        if sent == 0 {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        rest = &rest[sent..];
    }
}

/// SRAM in use, in KiB, by all processes and by this one, from the
/// kernel's table (xous-core kernel/src/syscall.rs, DebugFreeMem): a line
/// "PID <n>: <k> k <name>" per process, then "<k> k total".
#[cfg(all(target_os = "xous", feature = "baosec"))]
fn sram_kib() -> Option<(u32, u32)> {
    let mut page = Box::new(xous::PageBuf::new());
    page.clear();
    xous::rsyscall(xous::SysCall::PlatformSpecific(
        1,
        page.as_ptr(),
        0,
        0,
        0,
        0,
        0,
    ))
    .ok()?;
    let pid = format!("{}:", xous::process::id());
    let (mut all, mut this) = (None, None);
    for row in page.as_str().lines() {
        match row.split_whitespace().collect::<Vec<_>>()[..] {
            [kib, "k", "total"] => all = kib.parse().ok(),
            ["PID", n, kib, "k", ..] if n == pid => this = kib.parse().ok(),
            _ => {}
        }
    }
    Some((all?, this?))
}

/// On the Precursor, and in Renode's model of it, one image holds a build
/// for each opt-level, and they take turns in slots of 120 s: batch B of up
/// to 20 runs starts at 30 s + 120 s x slot + 720 s x (B - 1) after the
/// program starts, and stops early rather than run past its slot. Every
/// line goes to the log of the system, which prints it on its UART, and
/// starts with the opt-level and batch.
#[cfg(all(target_os = "xous", feature = "precursor"))]
fn main() {
    use std::time::Duration;
    const OPT: &str = env!(
        "LIBCRUX_BAOSEC_OPT",
        "set LIBCRUX_BAOSEC_OPT to the opt-level: 0, 1, 2, 3, s or z"
    );
    const SLOT: u64 = match OPT.as_bytes() {
        [b'0'] => 0,
        [b'1'] => 1,
        [b'2'] => 2,
        [b'3'] => 3,
        [b's'] => 4,
        [b'z'] => 5,
        _ => panic!("LIBCRUX_BAOSEC_OPT is not 0, 1, 2, 3, s or z"),
    };
    const SLOT_SECS: u64 = 120;
    let start = Instant::now();
    for batch in 1u64.. {
        let at = Duration::from_secs(30 + SLOT_SECS * SLOT + 6 * SLOT_SECS * (batch - 1));
        let end = at + Duration::from_secs(SLOT_SECS);
        std::thread::sleep(at.saturating_sub(start.elapsed()));
        let ms = start.elapsed().as_millis();
        print!("opt {OPT} batch {batch} start: {ms} ms\r\n");
        let (mut runs, mut last) = (0, Duration::ZERO);
        for n in 1..=20 {
            // A run as long as the last one must end 2 s before the slot does.
            if start.elapsed() + last + Duration::from_secs(2) > end {
                break;
            }
            let began = Instant::now();
            // Built at opt-level 0 the run goes about 144 KB deep.
            let out = std::thread::Builder::new()
                .stack_size(512 * 1024)
                .spawn(|| {
                    let mut out = String::from("libcrux on Precursor\r\n");
                    run(&mut out);
                    out.push_str("done\r\n");
                    out
                })
                .unwrap()
                .join()
                .unwrap();
            let mut text = String::new();
            for line in out.lines() {
                write!(text, "opt {OPT} batch {batch} run {n}: {line}\r\n").unwrap();
            }
            print!("{text}");
            last = began.elapsed();
            runs = n;
        }
        let ms = start.elapsed().as_millis();
        print!("opt {OPT} batch {batch} end: {ms} ms, {runs} runs\r\n");
    }
}
