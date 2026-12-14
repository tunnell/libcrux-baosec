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
computes one shared secret with each. As built, at opt-level "s", X25519 is the slower: 33.5 to
34.3 ms against 11.0 to 13.9 ms per ML-KEM-768 step. It also takes about twice the cycles per
instruction, likely because the code of its main loop does not fit the 16 KiB instruction cache
while it runs in place from RRAM. ML-KEM-768 needs more stack: 26.5 to 29.5 KiB per step against
1.8 KiB, measured in an emulator on a lab build with the same crates and settings, where each
step is its own function, and 4.6 KiB more for the key pair and ciphertext it keeps between
steps. On the badge, as built and run on a thread of its own, the whole run takes 32 KiB more
SRAM than an empty thread, by the kernel's count. libcrux's ML-KEM is not built for a small
stack; [pqm4](https://github.com/mupq/pqm4)'s stack-optimised one needs under 3 KiB on a
Cortex-M4.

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

Measured on a baosec-lite, 2026-12-08, with the branch `measure` (commit fd53b86). It times with
a cycle counter on the chip's BIO, counted at 350 MHz and checked against the system timer
(349.8 to 350.0 million cycles per second in every build), runs X25519 and ML-KEM-768 on a new
thread each time, and reads the kernel's SRAM table before the run, inside that thread at its
end, and after the run. Each row is one build, with only the program's opt-level changed, and at
3 and 0 its packing as a swap program; LTO, codegen-units 1 and panic abort stay. Times are
means of 20 runs in ms, each with an sd of 0.06 ms or less. Program is the ELF's .text, .rodata
and .data, in KB of 1000 bytes.

| Opt-level | Code runs from | Program [KB] | X25519 [ms] | ML-KEM-768 keygen [ms] | ML-KEM-768 encaps [ms] | ML-KEM-768 decaps [ms] | Total [ms] | SRAM for the run [KiB] |
|:---|:---|---:|---:|---:|---:|---:|---:|---:|
| 0\* | SRAM, swap program | 720 | 60.83 | 86.23 | 92.96 | 102.23 | 342.24 | 136 |
| 1 | RRAM | 361 | 31.48 | 29.23 | 30.64 | 31.66 | 123.01 | 28 |
| 2 | RRAM | 470 | 33.75 | 7.68 | 8.84 | 9.67 | 59.94 | 40 |
| 3 | SRAM, swap program | 575 | 22.79 | 5.03 | 5.62 | 6.37 | 39.81 | 28 |
| "s", as built | RRAM | 303 | 33.53 | 10.95 | 12.02 | 13.80 | 70.30 | 32 |
| "z" | RRAM | 234 | 31.97 | 19.44 | 20.80 | 23.29 | 95.49 | 52 |

Total is the mean of each run's X25519, keygen, encaps and decaps added together, so it can
differ by 0.01 ms from the sum of the rounded columns.

\* Level 0: means of 19 runs. In run 7 decaps took 192.9 ms, and the SRAM in use fell by 56 KiB
over that run, likely pages swapped out.

SRAM for the run is the thread running X25519 and ML-KEM-768 less an empty thread, by the
kernel's count in 4 KiB pages, in 15 of the 20 runs (14 at level 0). The thread gives it back at
its end; in 5 runs per level it was 4 KiB more, and the program kept those 4 KiB after the
thread ended. Levels 3 and 0 do not fit beside the system in the on-chip RRAM, so they run as
swap programs, their code paged into SRAM: 1952 to 1972 KiB of the 2048 are then in use at level
3 and 1852 to 1900 KiB at level 0, against 1524 to 1548 KiB at the four levels in RRAM. At level
3 X25519 takes 22.8 ms with its code in SRAM, against 31.5 to 33.7 ms at the four levels in
RRAM.

The program does not run FIPS 203's checks of the keys; libcrux offers them as separate
functions. Each run's new thread gets its stack pages on first touch, inside the timed steps.
The program on `main` is built at "s" and times with the system's 1 ms clock: over 20 runs its
ML-KEM-768 steps agree with the "s" row to within 0.15 ms, and X25519 takes about 0.7 ms longer
(mean 34.25 ms). It runs the cryptography on its main thread, whose stack pages stay, and shows
104 KiB of SRAM.

## On the Precursor

Measured on a Precursor, 2026-12-14, with the branch `precursor` (commit ef47264). One kernel
image holds six builds of the program, one per opt-level of the table above, which take turns in
slots of 120 s; each run is on a new thread, as on the badge. The code runs from the external
SRAM it is copied to at boot, and the times come from the system's 1 ms clock. The capture holds
two batches of 20 runs per level; all twelve were complete and gave the same secrets as `cargo
run`. The table takes the second batch, as planned before the run; in the first, X25519 took 29
percent longer at level 0 and 13 percent longer at level 3, for a reason we do not know, and
every other mean was within 6 percent. ML-KEM-768 is keygen, encaps and decaps added; ratio is
the Precursor's time over the Baochip's, from the table above (at level 0 over 19 runs).

| Opt-level | ML-KEM-768, Baochip [ms] | ML-KEM-768, Precursor [ms] | Ratio | X25519, Baochip [ms] | X25519, Precursor [ms] | Ratio |
|:---|---:|---:|---:|---:|---:|---:|
| 0 | 281.42 | 1190.10 | 4.2 | 60.83 | 331.60 | 5.5 |
| 1 | 91.53 | 377.35 | 4.1 | 31.48 | 141.30 | 4.5 |
| 2 | 26.19 | 101.65 | 3.9 | 33.75 | 138.70 | 4.1 |
| 3 | 17.02 | 72.95 | 4.3 | 22.79 | 143.75 | 6.3 |
| "s" | 36.77 | 151.00 | 4.1 | 33.53 | 149.00 | 4.4 |
| "z" | 63.53 | 274.40 | 4.3 | 31.97 | 137.40 | 4.3 |

The Precursor's CPU runs at 100 MHz and the Baochip's at 350 MHz, so the clocks alone make a
ratio of 3.5. The two builds of each level compile the same libcrux sources, and their
out-of-line libcrux functions match instruction for instruction at five of the six levels and in
51 of 65 at "z"; libcrux code inlined into other functions was not compared. Per ML-KEM-768
step, the Precursor needs 1.08 to 1.31 times the Baochip's mean cycles on its mean, and 1.03 to
1.19 times on its fastest of the 20 runs. The gap between the two is likely its other services,
which share the core: its sd per step is 1 to 15 ms against 0.06 ms or less on the badge.
X25519's ratio is higher at levels 3 and 0, where the badge ran the builds from SRAM, likely
because its X25519 is faster there: at level 3 it takes 22.8 ms against 31.5 to 33.7 ms at the
four levels in RRAM. The 100 MHz is the nominal clock, not measured, and the Precursor's SRAM
for the run is not measured: its kernel has no call for the table.

To build it, in the clone from Build with its toolkit:

    git checkout precursor
    for L in 0 1 2 3 s z; do
        LIBCRUX_BAOSEC_OPT=$L CARGO_PROFILE_RELEASE_OPT_LEVEL=$L cargo build --release --locked \
            --target riscv32imac-unknown-xous-elf --no-default-features --features precursor \
            --target-dir target/opt-$L
    done

The ELFs are `target/opt-L/riscv32imac-unknown-xous-elf/release/libcrux-baosec`, for L in 0, 1,
2, 3, s and z.

Then put the six ELFs in one image with `cargo xtask app-image libcrux-o0:<ELF> ...
libcrux-oz:<ELF>` in a xous-core that your Precursor's loader accepts, and flash only the kernel
with `usb_update.py -k xous.img`. Ours used xous-core 9def760e2 (`tunnell/xous-core`, branch
`sigchat-integration`), the kernel the Precursor already ran, with `--kernel-feature big-heap
--gdb-stub --git-describe v0.9.14-0-gd6be7b4 --git-rev d6be7b4`; the last two pin the version
that xtask otherwise takes from `git describe`, which fails on a tag such as `xas-v0.4`. The
results come out on the console UART, starting 30 s after the programs start, one level every
120 s, and again every 720 s.

## Possible extensions

Take the encapsulation seed from the serial port, so that a changed input gives a changed
secret while you watch.

## Acknowledgements

Thanks to Franziskus Kiefer and the [libcrux](https://github.com/celabshq/libcrux) project for
the help writing a quick demo. This program is the Baochip example from libcrux commit
[34c11d707](https://github.com/celabshq/libcrux/commit/34c11d70793dcfb8d7f4d8bab983182f61e7d607)
on the branch `franziskus/examples-bao`, ported to Xous.
