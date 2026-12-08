use core::fmt::Write;
use std::hint::black_box;
#[cfg(not(target_os = "xous"))]
use std::time::Instant;

#[cfg(target_os = "xous")]
use bio_clock::Instant;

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
#[cfg(target_os = "xous")]
fn main() {
    // Made before the first reading, so that no reading allocates.
    let mut page = Box::new(xous::PageBuf::new());
    let at_start = sram_kib(&mut page);
    let xns = xous_names::XousNames::new().unwrap();
    let gfx = ux_api::service::gfx::Gfx::new(&xns).unwrap();
    let usb = usb_bao1x::UsbHid::new();
    bio_clock::start().expect("BIO pages held by another process");
    let hz = bio_clock::measured_hz();
    loop {
        let mut out = String::from("\r\nlibcrux on Baochip-1x\r\n");
        write!(out, "BIO clock: {hz} Hz by the system timer\r\n").unwrap();
        let before = sram_kib(&mut page);
        let ((), empty) = on_new_thread(&mut page, &mut out, |_| ());
        let system = std::time::Instant::now();
        let ((x25519, mlkem768), thread) = on_new_thread(&mut page, &mut out, run);
        let system = system.elapsed();
        write!(out, "The run by the system timer: {system:?}\r\n").unwrap();
        let sram = sram_kib(&mut page);
        write_sram(&mut out, "SRAM at start of main", at_start);
        write_sram(&mut out, "SRAM", sram);
        write_change(
            &mut out,
            "Start of main to before the run",
            at_start,
            before,
        );
        write_change(&mut out, "Before to after the run", before, sram);
        write_change(&mut out, "Empty thread while it ran", empty[0], empty[1]);
        write_change(&mut out, "Empty thread at its end", empty[1], empty[2]);
        write_change(
            &mut out,
            "Thread of the run while it ran",
            thread[0],
            thread[1],
        );
        write_change(
            &mut out,
            "Thread of the run at its end",
            thread[1],
            thread[2],
        );
        out.push_str("done\r\n");
        show(&gfx, &out, x25519, mlkem768, sram);
        send(&usb, &out);
        usb.serial_wait_ascii(None);
    }
}

/// KiB of SRAM in use by all processes and by this one.
#[cfg(target_os = "xous")]
type Sram = Option<(u32, u32)>;

/// Runs `work` on a new thread and reads the table in it right after
/// `work`, while the thread's stack is mapped. The stack's pages get
/// memory when first touched and lose it when the thread ends.
#[cfg(target_os = "xous")]
fn on_new_thread<T: Send>(
    page: &mut xous::PageBuf,
    out: &mut String,
    work: impl FnOnce(&mut String) -> T + Send,
) -> (T, [Sram; 3]) {
    let before = sram_kib(page);
    let (result, during) = std::thread::scope(|scope| {
        std::thread::Builder::new()
            // Built at opt-level 0 the run goes about 144 KB deep.
            .stack_size(512 * 1024)
            .spawn_scoped(scope, || {
                let result = work(out);
                (result, sram_kib(page))
            })
            .unwrap()
            .join()
            .unwrap()
    });
    (result, [before, during, sram_kib(page)])
}

#[cfg(target_os = "xous")]
fn write_sram(out: &mut String, name: &str, sram: Sram) {
    match sram {
        Some((all, this)) => write!(
            out,
            "{name}: {all} of 2048 KiB in use, {this} KiB by this program\r\n"
        ),
        None => write!(out, "{name}: no reading\r\n"),
    }
    .unwrap();
}

#[cfg(target_os = "xous")]
fn write_change(out: &mut String, name: &str, from: Sram, to: Sram) {
    match (from, to) {
        (Some((all0, this0)), Some((all1, this1))) => {
            let (all, this) = (all1 as i32 - all0 as i32, this1 as i32 - this0 as i32);
            write!(
                out,
                "{name}: {all:+} KiB in all, {this:+} KiB by this program\r\n"
            )
        }
        _ => write!(out, "{name}: no reading\r\n"),
    }
    .unwrap();
}

/// ML-KEM-768's times and secret, then X25519's, then the SRAM in use, in
/// the small font. The times are taken from `out`.
#[cfg(target_os = "xous")]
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
            .and_then(|ms| ms.parse::<f64>().ok())
            .map_or("-".to_string(), |ms| format!("{ms:.1}"))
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
#[cfg(target_os = "xous")]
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
/// kernel's table, the one `test freemem` prints (xous-core
/// kernel/src/syscall.rs, DebugFreeMem): a line "PID <n>: <k> k <name>"
/// per process, then "<k> k total". Allocates nothing.
#[cfg(target_os = "xous")]
fn sram_kib(page: &mut xous::PageBuf) -> Sram {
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
    let pid = xous::process::id();
    let (mut all, mut this) = (None, None);
    for row in page.as_str().lines() {
        let mut words = row.split_whitespace();
        match (words.next(), words.next(), words.next(), words.next()) {
            (Some(kib), Some("k"), Some("total"), None) => all = kib.parse().ok(),
            (Some("PID"), Some(n), Some(kib), Some("k"))
                if n.strip_suffix(':').map(str::parse) == Some(Ok(pid)) =>
            {
                this = kib.parse().ok()
            }
            _ => {}
        }
    }
    Some((all?, this?))
}

/// A clock from BIO core 0's cycle counter x31 (30 bits, at fclk). The
/// core waits for a word in FIFO0 and answers with x31 in FIFO1. In the
/// baosec-lite image no process maps the BIO, so this one maps it.
#[cfg(target_os = "xous")]
mod bio_clock {
    use std::sync::atomic::{AtomicPtr, Ordering};
    use std::time::Duration;

    use bao1x_api::bio_code;

    // utralib 0.1.27 bao1x: HW_BIO_BDMA_BASE, HW_BIO_IMEM0_MEM, and the
    // word offsets of SFR_CTRL, SFR_FLEVEL, SFR_TXF0, SFR_RXF1, SFR_FIFO_CLR.
    const BIO: usize = 0x5012_4000;
    const IMEM0: usize = 0x5012_5000;
    const CTRL: usize = 0;
    const FLEVEL: usize = 3;
    const TXF0: usize = 4;
    const RXF1: usize = 9;
    const FIFO_CLR: usize = 18;
    /// Core 0's enable, restart and divider restart bits in SFR_CTRL.
    const CORE0: u32 = 0x111;
    /// fclk: boot1 sets the PLL to 700 MHz and fclk's divider to 0x7f.
    const HZ: u64 = 350_000_000;
    const MASK: u32 = 0x3fff_ffff;

    static REGS: AtomicPtr<u32> = AtomicPtr::new(std::ptr::null_mut());

    #[rustfmt::skip]
    bio_code!(stamp_code, BIO_STAMP_START, BIO_STAMP_END,
        "10:",
        "mv x5, x16",
        "mv x17, x31",
        "j 10b"
    );

    pub fn start() -> Result<(), xous::Error> {
        let rw = xous::MemoryFlags::R | xous::MemoryFlags::W;
        let regs = xous::map_memory(xous::MemoryAddress::new(BIO), None, 4096, rw)?;
        let imem = xous::map_memory(xous::MemoryAddress::new(IMEM0), None, 4096, rw)?;
        let (regs, imem) = (regs.as_mut_ptr() as *mut u32, imem.as_mut_ptr() as *mut u32);
        unsafe {
            let ctrl = regs.add(CTRL);
            ctrl.write_volatile(ctrl.read_volatile() & !CORE0);
            for (i, word) in stamp_code().0.as_chunks::<4>().0.iter().enumerate() {
                imem.add(i).write_volatile(u32::from_le_bytes(*word));
            }
            regs.add(FIFO_CLR).write_volatile(0b0011);
            ctrl.write_volatile(ctrl.read_volatile() | CORE0);
            // A restart of this program does not reset the BIO: let the core answer any request
            // left from before, then drop the answers.
            std::thread::sleep(Duration::from_millis(10));
            drain(regs);
        }
        REGS.store(regs, Ordering::Relaxed);
        Ok(())
    }

    /// Reads and drops every answer waiting in FIFO1, so that an old one is never taken for the
    /// next request's.
    unsafe fn drain(regs: *mut u32) {
        unsafe {
            while (regs.add(FLEVEL).read_volatile() >> 4) & 0xf != 0 {
                regs.add(RXF1).read_volatile();
            }
        }
    }

    fn cycles() -> u32 {
        let regs = REGS.load(Ordering::Relaxed);
        assert!(!regs.is_null(), "bio_clock::start not called");
        unsafe {
            drain(regs);
            regs.add(TXF0).write_volatile(0);
            let mut spins = 0u32;
            while (regs.add(FLEVEL).read_volatile() >> 4) & 0xf == 0 {
                spins += 1;
                assert!(spins < 1_000_000, "BIO core 0 does not answer");
            }
            regs.add(RXF1).read_volatile() & MASK
        }
    }

    /// BIO cycles per second over about one second of the system timer,
    /// busy, so that a wfi cannot stop either clock.
    pub fn measured_hz() -> u64 {
        let (t, c) = (std::time::Instant::now(), cycles());
        let ms = loop {
            let ms = t.elapsed().as_millis() as u64;
            if ms >= 1000 {
                break ms;
            }
        };
        let n = cycles().wrapping_sub(c) & MASK;
        n as u64 * 1000 / ms
    }

    #[derive(Clone, Copy)]
    pub struct Instant(u32);

    impl Instant {
        pub fn now() -> Self {
            Instant(cycles())
        }

        /// Wrong for intervals over 2^30 cycles, 3.07 s.
        pub fn elapsed(&self) -> Duration {
            let n = cycles().wrapping_sub(self.0) & MASK;
            Duration::from_micros(n as u64 * 1_000_000 / HZ)
        }
    }
}
