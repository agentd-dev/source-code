// SPDX-License-Identifier: AGPL-3.0-only
//! `zlib <in> <out>`: a file as a zlib stream (RFC 1950) of stored blocks.
//!
//! The `.dep-v0` section (dep_list.bzl) must be a zlib stream, and it is a
//! few tens of kilobytes: not worth a compression crate in the build.

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    // An empty file is still one (final, empty) block.
    let last = data.len().saturating_sub(1) / 0xffff;
    for i in 0..=last {
        let block = &data[i * 0xffff..data.len().min((i + 1) * 0xffff)];
        let len = block.len() as u16;
        out.push((i == last) as u8);
        out.extend(len.to_le_bytes());
        out.extend((!len).to_le_bytes());
        out.extend(block);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for byte in data {
        a = (a + u32::from(*byte)) % 65521;
        b = (b + a) % 65521;
    }
    out.extend((b << 16 | a).to_be_bytes());
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, from, to] = args.as_slice() else {
        panic!("usage: zlib <in> <out>");
    };
    let data = std::fs::read(from).expect("read the input");
    std::fs::write(to, zlib(&data)).expect("write the output");
}
