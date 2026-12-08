# libcrux on baosec

The Baochip example of [libcrux](https://github.com/celabshq/libcrux/tree/franziskus/examples-bao/crates/examples/bao)
as a Xous program for the DEF CON 34 badge (baosec, Baochip-1x). It computes the X25519 and
ML-KEM-768 shared secrets from the example's fixed inputs and prints them with the time each
operation takes and the SRAM in use. It holds no expected values: you compare the secrets by
hand.

> [!WARNING]
> The images are signed with the developer key. The first start after copying them, by a key
> press or by plugging in, erases the badge's secret keys and makes it a developer device, for
> good.

## Purpose

We want to show that the Signal protocol can run on the Baochip. libsignal 0.91 uses X25519 in
the Double Ratchet and ML-KEM-768 in SPQR, the post-quantum ratchet beside it, so this program
computes one shared secret with each. With this code X25519 is the slower: 33.6 to 34.3 ms
against 11.0 to 13.9 ms per ML-KEM-768 step. It also takes about twice the cycles per
instruction, likely because the code of its main loop does not fit the 16 KiB instruction cache
while it runs in place from RRAM. ML-KEM-768 needs more stack: 26.5 to 29.5 KiB per step against
1.8 KiB, measured in an emulator on a lab build with the same crates and settings, where each
step is its own function, and 4.6 KiB more for the key pair and ciphertext it keeps between
steps. On the badge, run on a thread of its own, the whole run takes 32 KiB more SRAM than an
empty thread, by the kernel's count. libcrux's ML-KEM is not built for a small stack;
[pqm4](https://github.com/mupq/pqm4)'s stack-optimised one needs under 3 KiB on a Cortex-M4.

libsignal uses x25519-dalek, and SPQR calls libcrux's incremental ML-KEM-768 API, which splits
the public key and the ciphertext in two; we could use both. PQXDH, the first key agreement,
uses Kyber1024, not tested here. A ratchet turn in libsignal computes two X25519 shared secrets
and one new key pair, so one call each is a floor for the ratchets' public-key work, not the
load of the protocol.

## Build

    git clone --recursive <this repository> libcrux-baosec && cd libcrux-baosec
    (cd xous-core && cargo xtask install-toolkit)
    cargo build --release --locked --target riscv32imac-unknown-xous-elf
    (cd xous-core && cargo xtask baosec-lite ../target/riscv32imac-unknown-xous-elf/release/libcrux-baosec~flash --no-timestamp)

The images are `loader.uf2`, `xous.uf2` and `swap.uf2` in
`xous-core/target/riscv32imac-unknown-xous-elf/release/`.

## Flash

Take the cells out. Hold any key while plugging the badge in, until the screen says
"Update mode". Copy `loader.uf2`, then `xous.uf2` and `swap.uf2`, to the `BAOCHIP` drive,
`sync`, and press a key once. To go back, copy the files of a
[release](https://ci.betrusted.io/releases/latest/baochip/dc34-badge/) the same way.

## Run

The screen shows the ML-KEM-768 shared secret, the X25519 one and the SRAM in use. For all of
the output, open the badge's serial port and press any key:

    tio /dev/ttyACM0

    libcrux on Baochip-1x
    X25519: <time>
    X25519: shared secret <64 hex digits>
    ML-KEM-768 keygen: <time>
    ML-KEM-768 encaps: <time>
    ML-KEM-768 decaps: <time>
    ML-KEM-768 encaps: shared secret <64 hex digits>
    ML-KEM-768 decaps: shared secret <64 hex digits>
    SRAM: <n> of 2048 KiB in use, <n> KiB by this program
    done

The SRAM figures are the kernel's count of the pages each process holds.

## Verify

`src/main.rs` also runs on your computer, and so does the example it comes from:

    cargo run --release

    git clone https://github.com/celabshq/libcrux && cd libcrux && git checkout 34c11d707
    cd crates/examples/bao && cargo run --release

The badge's secrets must equal both. They are not in the program: with the two secrets the
badge printed in `X` and `K`, this counts each value in it, and finds the inputs `PK_B` and
`SK_A` once and the secrets not at all, `[1, 1, 0, 0]`:

    python3 -c 'import sys; d = open(sys.argv[1], "rb").read(); print([d.count(bytes.fromhex(v)) for v in sys.argv[2:]])' \
        target/riscv32imac-unknown-xous-elf/release/libcrux-baosec \
        0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20 \
        1011111111111111111111111111111111111111111111111111111111111151 \
        $X $K

## Results

Measured on a baosec-lite, 2026-12-08, with the branch `measure` (commit e9e8a0c). It times with
a cycle counter on the chip's BIO, runs X25519 and ML-KEM-768 on a new thread each time, and
reads the kernel's SRAM table before the run, inside that thread at its end, and after the run.
Built as above: opt-level "s", LTO, code run in place from RRAM. 20 runs. The times count BIO
cycles at 350 MHz; at start the BIO counted 349,757,344 cycles in one second of the system
timer, 350 MHz to within that timer's 1 ms.

| Operation | Mean | sd |
|---|---|---|
| X25519 | 33.63 ms | 0.04 ms |
| ML-KEM-768 keygen | 11.00 ms | 0.03 ms |
| ML-KEM-768 encaps | 12.08 ms | 0.02 ms |
| ML-KEM-768 decaps | 13.88 ms | 0.03 ms |

Each run's new thread gets its stack pages on first touch, inside the timed steps. The program
does not run FIPS 203's checks of the keys; libcrux offers them as separate functions. On
`main`, timed with the system's 1 ms clock over 20 runs, the ML-KEM-768 steps agree to within
0.1 ms, and X25519 takes about 0.6 ms longer (mean 34.25 ms).

SRAM, by the kernel's count: X25519 and ML-KEM-768 on a thread of their own take 40 KiB, 32 KiB
more than an empty thread, and give it all back when the thread ends. With USB and the screen
set up, the program holds 72 to 76 KiB and the whole system 1524 to 1528 of 2048 KiB. The code
runs from RRAM and is not counted. On `main`, which runs the cryptography on its main thread,
the program shows 104 KiB.

## Possible extensions

Take the encapsulation seed from the serial port, so that a changed input gives a changed
secret while you watch.

## Acknowledgements

Thanks to Franziskus Kiefer and the [libcrux](https://github.com/celabshq/libcrux) project for
the help writing a quick demo. This program is the Baochip example from libcrux commit
[34c11d707](https://github.com/celabshq/libcrux/commit/34c11d70793dcfb8d7f4d8bab983182f61e7d607)
on the branch `franziskus/examples-bao`, ported to Xous.
