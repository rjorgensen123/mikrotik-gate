# Third-party licenses

mikrotik-gate's own code is licensed under MIT OR Apache-2.0, at the recipient's choice; see
[`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE). This file lists what
mikrotik-gate builds on that is not its own, and the license each part declares. Nothing in the
repository itself is third-party code.

The license given for each crate is the one the crate itself declares: the `license` field of its
manifest.

## Rust crates

These are not in the repository: cargo fetches them from crates.io. The list covers every package
in `Cargo.lock` except `mikrotik-gate` itself, with one row per crate name; the versions are in
`Cargo.lock`.

"Used by" says what compiles the crate, on any target platform: `mikrotik-gate` (a build of the
library without features), `mikrotik-gate with russh-transport` (only a build with that feature),
`tests and build only` (the dev-dependencies and the build scripts), or `not built` (in
`Cargo.lock`, but no build of mikrotik-gate on any target compiles it).

| Crate | License | Used by |
|---|---|---|
| aead | MIT OR Apache-2.0 | mikrotik-gate |
| aegis | MIT | mikrotik-gate |
| aes | MIT OR Apache-2.0 | mikrotik-gate |
| aes-gcm | Apache-2.0 OR MIT | mikrotik-gate |
| argon2 | MIT OR Apache-2.0 | mikrotik-gate |
| async-trait | MIT OR Apache-2.0 | mikrotik-gate |
| autocfg | Apache-2.0 OR MIT | tests and build only |
| base16ct | Apache-2.0 OR MIT | mikrotik-gate |
| base64ct | Apache-2.0 OR MIT | mikrotik-gate |
| bitflags | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| blake2 | MIT OR Apache-2.0 | mikrotik-gate |
| block-buffer | MIT OR Apache-2.0 | mikrotik-gate |
| block-padding | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| bumpalo | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| byteorder | Unlicense OR MIT | mikrotik-gate with russh-transport |
| bytes | MIT | mikrotik-gate with russh-transport |
| cbc | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| cc | MIT OR Apache-2.0 | tests and build only |
| cfg-if | MIT OR Apache-2.0 | mikrotik-gate |
| cfg_aliases | MIT | tests and build only |
| chacha20 | MIT OR Apache-2.0 | mikrotik-gate |
| chacha20poly1305 | Apache-2.0 OR MIT | mikrotik-gate |
| cipher | MIT OR Apache-2.0 | mikrotik-gate |
| cmov | Apache-2.0 OR MIT | mikrotik-gate |
| const-oid | Apache-2.0 OR MIT | mikrotik-gate |
| cpubits | MIT OR Apache-2.0 | mikrotik-gate |
| cpufeatures | MIT OR Apache-2.0 | mikrotik-gate |
| crypto-bigint | Apache-2.0 OR MIT | mikrotik-gate |
| crypto-common | MIT OR Apache-2.0 | mikrotik-gate |
| crypto-primes | Apache-2.0 OR MIT | mikrotik-gate with russh-transport |
| ctr | MIT OR Apache-2.0 | mikrotik-gate |
| ctutils | Apache-2.0 OR MIT | mikrotik-gate |
| curve25519-dalek | BSD-3-Clause | mikrotik-gate |
| curve25519-dalek-derive | MIT/Apache-2.0 | mikrotik-gate |
| data-encoding | MIT | mikrotik-gate with russh-transport |
| delegate | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| der | Apache-2.0 OR MIT | mikrotik-gate |
| des | MIT OR Apache-2.0 | not built |
| digest | MIT OR Apache-2.0 | mikrotik-gate |
| ecdsa | Apache-2.0 OR MIT | mikrotik-gate |
| ed25519 | Apache-2.0 OR MIT | mikrotik-gate |
| ed25519-dalek | BSD-3-Clause | mikrotik-gate |
| elliptic-curve | Apache-2.0 OR MIT | mikrotik-gate |
| enum_dispatch | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| ff | MIT/Apache-2.0 | mikrotik-gate |
| fiat-crypto | MIT OR Apache-2.0 OR BSD-1-Clause | mikrotik-gate |
| find-msvc-tools | MIT OR Apache-2.0 | tests and build only |
| futures | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| futures-channel | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| futures-core | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| futures-executor | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| futures-io | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| futures-macro | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| futures-sink | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| futures-task | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| futures-util | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| getrandom | MIT OR Apache-2.0 | mikrotik-gate |
| ghash | Apache-2.0 OR MIT | mikrotik-gate |
| group | MIT/Apache-2.0 | mikrotik-gate |
| hex-literal | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| hkdf | MIT OR Apache-2.0 | mikrotik-gate |
| hmac | MIT OR Apache-2.0 | mikrotik-gate |
| hybrid-array | MIT OR Apache-2.0 | mikrotik-gate |
| inout | MIT OR Apache-2.0 | mikrotik-gate |
| js-sys | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| keccak | Apache-2.0 OR MIT | mikrotik-gate |
| kem | Apache-2.0 OR MIT | mikrotik-gate |
| krypto | MIT OR Apache-2.0 | mikrotik-gate |
| libc | MIT OR Apache-2.0 | mikrotik-gate |
| log | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| memchr | Unlicense OR MIT | mikrotik-gate with russh-transport |
| mio | MIT | mikrotik-gate with russh-transport |
| ml-dsa | Apache-2.0 OR MIT | mikrotik-gate |
| ml-kem | Apache-2.0 OR MIT | mikrotik-gate |
| module-lattice | Apache-2.0 OR MIT | mikrotik-gate |
| nix | MIT | mikrotik-gate with russh-transport |
| num-bigint | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| num-integer | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| num-traits | MIT OR Apache-2.0 | mikrotik-gate |
| once_cell | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| p256 | Apache-2.0 OR MIT | mikrotik-gate |
| p384 | Apache-2.0 OR MIT | mikrotik-gate with russh-transport |
| p521 | Apache-2.0 OR MIT | mikrotik-gate with russh-transport |
| pageant | Apache-2.0 | mikrotik-gate with russh-transport |
| password-hash | MIT OR Apache-2.0 | mikrotik-gate |
| pem-rfc7468 | Apache-2.0 OR MIT | mikrotik-gate |
| phc | Apache-2.0 OR MIT | mikrotik-gate |
| pin-project-lite | Apache-2.0 OR MIT | mikrotik-gate |
| pkcs1 | Apache-2.0 OR MIT | mikrotik-gate with russh-transport |
| pkcs8 | Apache-2.0 OR MIT | mikrotik-gate |
| poly1305 | Apache-2.0 OR MIT | mikrotik-gate |
| polyval | Apache-2.0 OR MIT | mikrotik-gate |
| primefield | Apache-2.0 OR MIT | mikrotik-gate |
| primeorder | Apache-2.0 OR MIT | mikrotik-gate |
| proc-macro2 | MIT OR Apache-2.0 | mikrotik-gate |
| quote | MIT OR Apache-2.0 | mikrotik-gate |
| r-efi | MIT OR Apache-2.0 OR LGPL-2.1-or-later | mikrotik-gate |
| rand | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| rand_core | MIT OR Apache-2.0 | mikrotik-gate |
| rfc6979 | Apache-2.0 OR MIT | mikrotik-gate |
| ring | Apache-2.0 AND ISC | mikrotik-gate with russh-transport |
| rsa | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| russh | Apache-2.0 | mikrotik-gate with russh-transport |
| russh-cryptovec | Apache-2.0 | mikrotik-gate with russh-transport |
| russh-util | Apache-2.0 | mikrotik-gate with russh-transport |
| rustc_version | MIT OR Apache-2.0 | tests and build only |
| rustversion | MIT OR Apache-2.0 | tests and build only |
| sec1 | Apache-2.0 OR MIT | mikrotik-gate |
| semver | MIT OR Apache-2.0 | tests and build only |
| serde | MIT OR Apache-2.0 | not built |
| serde_core | MIT OR Apache-2.0 | not built |
| serde_derive | MIT OR Apache-2.0 | not built |
| serdect | Apache-2.0 OR MIT | not built |
| sha1 | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| sha2 | MIT OR Apache-2.0 | mikrotik-gate |
| sha3 | MIT OR Apache-2.0 | mikrotik-gate |
| shake | MIT OR Apache-2.0 | mikrotik-gate |
| shlex | MIT OR Apache-2.0 | tests and build only |
| signature | Apache-2.0 OR MIT | mikrotik-gate |
| slab | MIT | mikrotik-gate with russh-transport |
| socket2 | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| softaes | MIT | mikrotik-gate |
| spki | Apache-2.0 OR MIT | mikrotik-gate |
| sponge-cursor | MIT OR Apache-2.0 | mikrotik-gate |
| ssh-cipher | Apache-2.0 OR MIT | mikrotik-gate with russh-transport |
| ssh-encoding | Apache-2.0 OR MIT | mikrotik-gate with russh-transport |
| ssh-key | Apache-2.0 OR MIT | mikrotik-gate with russh-transport |
| subtle | BSD-3-Clause | mikrotik-gate |
| syn | MIT OR Apache-2.0 | mikrotik-gate |
| thiserror | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| thiserror-impl | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| tokio | MIT | mikrotik-gate with russh-transport |
| tokio-macros | MIT | mikrotik-gate with russh-transport |
| tracing | MIT | mikrotik-gate |
| tracing-attributes | MIT | mikrotik-gate |
| tracing-core | MIT | mikrotik-gate |
| typenum | MIT OR Apache-2.0 | mikrotik-gate |
| unicode-ident | (MIT OR Apache-2.0) AND Unicode-3.0 | mikrotik-gate |
| universal-hash | MIT OR Apache-2.0 | mikrotik-gate |
| untrusted | ISC | mikrotik-gate with russh-transport |
| wasi | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | mikrotik-gate with russh-transport |
| wasm-bindgen | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| wasm-bindgen-futures | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| wasm-bindgen-macro | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| wasm-bindgen-macro-support | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| wasm-bindgen-shared | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| web-time | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows-collections | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows-core | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows-future | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows-implement | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows-interface | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows-link | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows-numerics | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows-result | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows-strings | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows-sys | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows-targets | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows-threading | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows_aarch64_gnullvm | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows_aarch64_msvc | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows_i686_gnu | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows_i686_gnullvm | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows_i686_msvc | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows_x86_64_gnu | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows_x86_64_gnullvm | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| windows_x86_64_msvc | MIT OR Apache-2.0 | mikrotik-gate with russh-transport |
| wnaf | Apache-2.0 OR MIT | mikrotik-gate |
| x-wing | Apache-2.0 OR MIT | mikrotik-gate |
| x25519-dalek | BSD-3-Clause | mikrotik-gate |
| zeroize | Apache-2.0 OR MIT | mikrotik-gate |
