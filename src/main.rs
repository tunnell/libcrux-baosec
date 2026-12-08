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
#[cfg(target_os = "xous")]
fn main() {
    let xns = xous_names::XousNames::new().unwrap();
    let gfx = ux_api::service::gfx::Gfx::new(&xns).unwrap();
    let usb = usb_bao1x::UsbHid::new();
    loop {
        let mut out = String::from("\r\nlibcrux on Baochip-1x\r\n");
        let (x25519, mlkem768) = run(&mut out);
        out.push_str("done\r\n");
        show(&gfx, x25519, mlkem768);
        send(&usb, &out);
        usb.serial_wait_ascii(None);
    }
}

/// The ML-KEM-768 secret, then the X25519 one, in the small font.
#[cfg(target_os = "xous")]
fn show(gfx: &ux_api::service::gfx::Gfx, x25519: Option<[u8; 32]>, mlkem768: [u8; 32]) {
    use ux_api::minigfx::{Point, Rectangle, TextBounds, TextView};

    let screen = Rectangle::new(Point::new(0, 0), Point::new(127, 127));
    let mut view = TextView::new(
        ux_api::service::api::Gid::dummy(),
        TextBounds::BoundingBox(screen),
    );
    view.style = blitstr2::GlyphStyle::Small;
    view.margin = Point::new(1, 1);
    view.draw_border = false;
    write!(view, "ML-KEM-768\n").unwrap();
    write_bytes(&mut view, mlkem768);
    write!(view, "\nX25519\n").unwrap();
    match x25519 {
        Some(ss) => write_bytes(&mut view, ss),
        None => write!(view, "FAILED").unwrap(),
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
