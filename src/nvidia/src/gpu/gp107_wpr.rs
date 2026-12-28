// SPDX-License-Identifier: MIT
//
// GP107 protected-memory image layout reference: Linux v6.8 Nouveau
// nvkm/subdev/acr/gp102.c, nvkm/subdev/acr/lsfw.c,
// nvkm/engine/gr/gm200.c, and nvkm/engine/sec2/gp102.c.
// Copyright 2015 Red Hat Inc.
// Copyright 2019 Red Hat Inc.
// Copyright (c) 2017, NVIDIA CORPORATION. All rights reserved.
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included
// in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER(S) OR AUTHOR(S) BE LIABLE FOR ANY CLAIM, DAMAGES OR
// OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
// ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
// OTHER DEALINGS IN THE SOFTWARE.

use super::lsf_entry::{BootstrapOwner, Entry, Loader, Placement, Policy};
use super::lsf_image::Signature;
use super::wpr_blob::{FALCON_FECS, FALCON_GPCCS, FALCON_SEC2};

const FIRST_LSB: u32 = 0x300;
const WPR_ALIGNMENT: u32 = 0x4_0000;
const SEC2_EMEM_ARGUMENT: u32 = 0x100_0000;
const SEC2_UCODE_DMA: u32 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Firmware,
    Placement,
    Output,
}

#[derive(Clone, Copy)]
pub struct GraphicsFirmware<'a> {
    pub bootloader: &'a [u8],
    pub instructions: &'a [u8],
    pub data: &'a [u8],
    pub signature: &'a [u8],
}

#[derive(Clone, Copy)]
pub struct Sec2Firmware<'a> {
    pub descriptor: &'a [u8],
    pub image: &'a [u8],
    pub signature: &'a [u8],
}

struct Client<'a> {
    signature: Signature<'a>,
    loader: Loader,
    parts: [&'a [u8]; 3],
    image_bytes: u32,
}

fn aligned(value: u32, alignment: u32) -> Result<u32, Error> {
    Ok(value.checked_add(alignment - 1).ok_or(Error::Placement)? & !(alignment - 1))
}

fn word(input: &[u8], offset: usize) -> Result<u32, Error> {
    let field = input
        .get(offset..offset.checked_add(4).ok_or(Error::Firmware)?)
        .ok_or(Error::Firmware)?;
    Ok(u32::from_le_bytes(
        field.try_into().map_err(|_| Error::Firmware)?,
    ))
}

fn signed_for(signature: &[u8], id: u32) -> Result<Signature<'_>, Error> {
    let parsed = Signature::parse(signature).map_err(|_| Error::Firmware)?;
    if parsed.falcon_id() != id || parsed.supports_versioning() == 0 {
        return Err(Error::Firmware);
    }
    Ok(parsed)
}

#[inline(always)]
fn graphics(input: GraphicsFirmware<'_>, id: u32) -> Result<Client<'_>, Error> {
    let descriptor = word(input.bootloader, 12)? as usize;
    let image_start = word(input.bootloader, 16)? as usize;
    let Some(descriptor) = input
        .bootloader
        .get(descriptor..)
        .and_then(|bytes| bytes.get(..24))
    else {
        return Err(Error::Firmware);
    };
    let bootloader_size = aligned(word(descriptor, 12)?, 256)?;
    let code_offset = word(descriptor, 8)?;
    let available = word(input.bootloader, 20)?;
    if bootloader_size == 0
        || code_offset
            .checked_add(bootloader_size)
            .ok_or(Error::Firmware)?
            > available
        || input.instructions.is_empty()
        || input.data.is_empty()
    {
        return Err(Error::Firmware);
    }
    let code_start = image_start
        .checked_add(code_offset as usize)
        .ok_or(Error::Firmware)?;
    let bootloader_end = code_start
        .checked_add(bootloader_size as usize)
        .ok_or(Error::Firmware)?;
    let bootloader = input
        .bootloader
        .get(code_start..bootloader_end)
        .ok_or(Error::Firmware)?;
    let bootloader_imem_offset = word(descriptor, 0)?
        .checked_mul(256)
        .ok_or(Error::Firmware)?;
    let code_size = aligned(
        u32::try_from(input.instructions.len()).map_err(|_| Error::Firmware)?,
        256,
    )?;
    let data_size = aligned(
        u32::try_from(input.data.len()).map_err(|_| Error::Firmware)?,
        256,
    )?;
    let app_size = code_size.checked_add(data_size).ok_or(Error::Firmware)?;
    Ok(Client {
        signature: signed_for(input.signature, id)?,
        loader: Loader {
            bootloader_size,
            bootloader_imem_offset,
            app_start: bootloader_size,
            app_size,
            app_entry: 0,
            code_offset: 0,
            code_size,
            data_offset: code_size,
            data_size,
        },
        parts: [bootloader, input.instructions, input.data],
        image_bytes: bootloader_size
            .checked_add(app_size)
            .ok_or(Error::Firmware)?,
    })
}

#[inline(always)]
fn sec2(input: Sec2Firmware<'_>) -> Result<Client<'_>, Error> {
    let desc = input.descriptor;
    if desc.len() != word(desc, 0)? as usize || word(desc, 80)? != 0 {
        return Err(Error::Firmware);
    }
    let loader = Loader {
        bootloader_size: aligned(word(desc, 84)?, 256)?,
        bootloader_imem_offset: word(desc, 88)?,
        app_start: word(desc, 96)?,
        app_size: aligned(word(desc, 100)?, 256)?,
        app_entry: word(desc, 108)?,
        code_offset: word(desc, 116)?,
        code_size: word(desc, 120)?,
        data_offset: word(desc, 124)?,
        data_size: word(desc, 128)?,
    };
    let image_bytes = loader
        .app_start
        .checked_add(loader.app_size)
        .ok_or(Error::Firmware)?;
    let code_end = loader
        .code_offset
        .checked_add(loader.code_size)
        .ok_or(Error::Firmware)?;
    let data_end = loader
        .data_offset
        .checked_add(loader.data_size)
        .ok_or(Error::Firmware)?;
    if image_bytes as usize != input.image.len()
        || loader.bootloader_size == 0
        || loader.app_start < loader.bootloader_size
        || (loader.app_start | loader.code_offset | loader.data_offset) & 255 != 0
        || code_end > loader.data_offset
        || data_end > loader.app_size
    {
        return Err(Error::Firmware);
    }
    Ok(Client {
        signature: signed_for(input.signature, FALCON_SEC2)?,
        loader,
        parts: [input.image, &[], &[]],
        image_bytes,
    })
}

fn next_entry(cursor: u32, bytes: u32) -> Result<u32, Error> {
    Placement::calculate(cursor, bytes, None)
        .map(|placement| placement.next_offset)
        .map_err(|_| Error::Placement)
}

#[inline(never)]
fn write_entry(
    client: &Client<'_>,
    cursor: u32,
    index: usize,
    wpr_address: u64,
    output: &mut [u8],
) -> Result<u32, Error> {
    let controller = client.signature.falcon_id() == FALCON_SEC2;
    let mut entry = Entry::from_loader(
        client.signature,
        client.loader,
        client.image_bytes,
        Policy {
            bootstrap_owner: BootstrapOwner::Seven,
            falcon_3a2: !controller,
            owner_513: false,
        },
    );
    let placement = entry.place(cursor).map_err(|_| Error::Placement)?;
    let (table, records) = output.split_at_mut(placement.lsb_offset as usize);
    entry
        .write_headers(&mut table[index * 24..], records, true)
        .map_err(|_| Error::Placement)?;
    let img = placement.image_offset as usize;
    let code = img + (client.loader.app_start + client.loader.code_offset) as usize;
    let data = img + (client.loader.app_start + client.loader.data_offset) as usize;
    for (offset, payload) in [img, code, data].into_iter().zip(client.parts.iter()) {
        for (byte, source) in output[offset..offset + payload.len()]
            .iter_mut()
            .zip(payload.iter())
        {
            *byte = core::hint::black_box(*source);
        }
    }
    entry
        .write_boot_descriptor(
            wpr_address,
            if controller { SEC2_UCODE_DMA } else { 0 },
            controller.then_some(SEC2_EMEM_ARGUMENT),
            &mut output[placement.bootloader_data_offset as usize..],
        )
        .map_err(|_| Error::Placement)?;
    Ok(placement.next_offset)
}

// Keep the descriptor parser and each serialization in a separate frame:
// the kernel target cannot use aggregate stack copies via memcpy.
#[inline(never)]
fn inspect_graphics(input: GraphicsFirmware<'_>, id: u32) -> Result<u32, Error> {
    Ok(graphics(input, id)?.image_bytes)
}
#[inline(never)]
fn inspect_sec2(input: Sec2Firmware<'_>) -> Result<u32, Error> {
    Ok(sec2(input)?.image_bytes)
}
#[inline(never)]
fn write_graphics(
    input: GraphicsFirmware<'_>,
    id: u32,
    cursor: u32,
    index: usize,
    wpr_address: u64,
    output: &mut [u8],
) -> Result<u32, Error> {
    write_entry(&graphics(input, id)?, cursor, index, wpr_address, output)
}
#[inline(never)]
fn write_sec2(
    input: Sec2Firmware<'_>,
    cursor: u32,
    wpr_address: u64,
    output: &mut [u8],
) -> Result<u32, Error> {
    write_entry(&sec2(input)?, cursor, 2, wpr_address, output)
}

/// Builds the signed GP107 shadow image for a caller-provided final WPR
/// address. The returned size is one region; the paired shadow and protected
/// regions each occupy that many bytes. Signature verification belongs to ACR.
pub fn compose(
    fecs: GraphicsFirmware<'_>,
    gpccs: GraphicsFirmware<'_>,
    controller: Sec2Firmware<'_>,
    wpr_address: u64,
    output: &mut [u8],
) -> Result<u32, Error> {
    if wpr_address & u64::from(WPR_ALIGNMENT - 1) != 0 {
        return Err(Error::Placement);
    }
    let next = next_entry(FIRST_LSB, inspect_graphics(fecs, FALCON_FECS)?)?;
    let next = next_entry(next, inspect_graphics(gpccs, FALCON_GPCCS)?)?;
    let next = next_entry(next, inspect_sec2(controller)?)?;
    let region = aligned(next, WPR_ALIGNMENT)?;
    wpr_address
        .checked_add(u64::from(region))
        .ok_or(Error::Placement)?;
    let output = output.get_mut(..region as usize).ok_or(Error::Output)?;
    for byte in output.iter_mut() {
        *byte = core::hint::black_box(0);
    }
    let next = write_graphics(fecs, FALCON_FECS, FIRST_LSB, 0, wpr_address, output)?;
    let next = write_graphics(gpccs, FALCON_GPCCS, next, 1, wpr_address, output)?;
    write_sec2(controller, next, wpr_address, output)?;
    output[3 * 24..3 * 24 + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    Ok(region)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;
    use std::vec::Vec;

    // ── helpers ──────────────────────────────────────────────────────────────

    /// Build a minimal fake bootloader (>=24-byte header + 24-byte descriptor).
    /// Header words: [0..12]=unused, [12..16]=desc_offset, [16..20]=image_start,
    /// [20..24]=available_bytes.  Descriptor words: [0..4]=imem_pages (×256),
    /// [8..12]=code_offset, [12..16]=bootloader_size_raw.
    ///
    /// The buffer carries the whole payload `graphics` slices out of the bootloader,
    /// not just the descriptor: `code_start = image_start + code_offset` and the span
    /// runs `aligned(bootloader_size_raw, 256)` bytes, so offsets 72..328 must exist.
    /// A header+descriptor-only buffer (48 bytes) would make `graphics` fail the
    /// `bootloader.get(code_start..bootloader_end)` lookup instead of reaching the
    /// guard a test wants to pin down.
    fn fake_bootloader(desc_off: usize, image_start: usize, available: u32) -> Vec<u8> {
        let code_offset = 24usize;
        let bootloader_size = 256usize;
        let len = (desc_off + 24).max(image_start + code_offset + bootloader_size);
        let mut v = vec![0u8; len];
        v[12..16].copy_from_slice(&(desc_off as u32).to_le_bytes());
        v[16..20].copy_from_slice(&(image_start as u32).to_le_bytes());
        v[20..24].copy_from_slice(&available.to_le_bytes());
        // descriptor: imem_pages=1, code_offset=24, bootloader_size_raw=256
        v[desc_off..desc_off + 4].copy_from_slice(&1u32.to_le_bytes());
        v[desc_off + 8..desc_off + 12].copy_from_slice(&24u32.to_le_bytes());
        v[desc_off + 12..desc_off + 16].copy_from_slice(&256u32.to_le_bytes());
        v
    }

    /// Build a 192-byte Signature that passes Signature::parse (dep_count at word 84 ≤ 11)
    /// and reports the given falcon_id (word 72) and supports_versioning (word 76 ≠ 0).
    fn fake_signature(falcon_id: u32) -> Vec<u8> {
        let mut s = vec![0u8; 192];
        s[72..76].copy_from_slice(&falcon_id.to_le_bytes()); // falcon_id()
        s[76..80].copy_from_slice(&1u32.to_le_bytes()); // supports_versioning() != 0
        s[84..88].copy_from_slice(&0u32.to_le_bytes()); // dep_count = 0 (≤ 11)
        s
    }

    // ── compose: WPR alignment check ─────────────────────────────────────────

    #[test]
    fn compose_rejects_misaligned_wpr_address() {
        // WPR_ALIGNMENT = 0x4_0000; any address not a multiple of 256 KiB is rejected
        // BEFORE any firmware parsing, so the inputs can be empty slices.
        let empty: &[u8] = &[];
        let fw = GraphicsFirmware {
            bootloader: empty,
            instructions: empty,
            data: empty,
            signature: empty,
        };
        let sec2 = Sec2Firmware {
            descriptor: empty,
            image: empty,
            signature: empty,
        };
        // wpr_address 0x4_0004 is misaligned by 4 bytes
        assert_eq!(
            compose(fw, fw, sec2, u64::from(WPR_ALIGNMENT) + 4, &mut []),
            Err(Error::Placement)
        );
    }

    // ── word(): safe u32 extraction ──────────────────────────────────────────

    #[test]
    fn word_rejects_out_of_bounds_offset() {
        let short = [0u8; 2];
        assert_eq!(word(&short, 0), Err(Error::Firmware)); // only 2 bytes, need 4
        assert_eq!(word(&[], 0), Err(Error::Firmware));
    }

    #[test]
    fn word_reads_little_endian_u32() {
        let buf = [0x78u8, 0x56, 0x34, 0x12];
        assert_eq!(word(&buf, 0), Ok(0x12345678));
    }

    // ── graphics(): empty instructions rejected ─────────────────────────────

    #[test]
    fn graphics_rejects_empty_instructions() {
        let bl = fake_bootloader(24, 48, 1024);
        let sig = fake_signature(FALCON_FECS);
        // Control case first: with the same fixture and nonempty instructions the call
        // must succeed, so the empty-instructions guard is the only thing that can make
        // the assertion below fail.
        let accepted = GraphicsFirmware {
            bootloader: &bl,
            instructions: &[0u8; 256],
            data: &[0u8; 256],
            signature: &sig,
        };
        assert!(
            graphics(accepted, FALCON_FECS).is_ok(),
            "fixture must parse and load with nonempty instructions"
        );
        let rejected = GraphicsFirmware {
            bootloader: &bl,
            instructions: &[],
            data: &[0u8; 256],
            signature: &sig,
        };
        assert_eq!(graphics(rejected, FALCON_FECS).err(), Some(Error::Firmware));
    }

    // ── Placement::calculate (exposed through next_entry) ────────────────────

    #[test]
    fn next_entry_advances_cursor_past_image_and_boot_data() {
        // image_bytes = 0 → cursor=FIRST_LSB=0x300 → lsb@0x300, image@align(0x3f0,4096)=0x1000
        // bootdata = align(0x1000, 256) = 0x1000; next = 0x1000 + 256 = 0x1100
        let r = next_entry(0x300, 0);
        assert!(r.is_ok(), "next_entry(0x300, 0) = {r:?}");
        let next = r.unwrap();
        assert!(next > 0x300, "next {next:#x} must exceed cursor 0x300");
    }
}
