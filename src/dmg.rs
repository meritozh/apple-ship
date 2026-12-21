use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value};

use crate::macos;

const WINDOW_WIDTH: u16 = 540;
const WINDOW_HEIGHT: u16 = 360;
const WINDOW_BOUNDS: &str = "{{200, 300}, {540, 360}}";
const FWI0_TOP: u16 = 200;
const FWI0_LEFT: u16 = 200;
const FWI0_BOTTOM: u16 = FWI0_TOP + WINDOW_HEIGHT;
const FWI0_RIGHT: u16 = FWI0_LEFT + WINDOW_WIDTH;

const APP_ICON_X: u32 = 150;
const APPLICATIONS_ICON_X: u32 = 390;
const ICON_Y: u32 = 158;

const BUDDY_HEADER_OFFSET: u32 = 0x0000;
const BUDDY_HEADER_SIZE_LOG2: u32 = 5;
const DSDB_OFFSET: u32 = 0x0020;
const DSDB_SIZE_LOG2: u32 = 5;
const LEAF_OFFSET: u32 = 0x1000;
const LEAF_SIZE_LOG2: u32 = 12;
const LEAF_PAGE_SIZE: usize = 1 << LEAF_SIZE_LOG2;
const ALLOC_OFFSET: u32 = 0x2000;
const ALLOC_SIZE_LOG2: u32 = 11;
const ALLOC_SIZE: usize = 1 << ALLOC_SIZE_LOG2;
const BUDDY_TOTAL_SIZE: usize = (ALLOC_OFFSET as usize) + ALLOC_SIZE;
const BLOCK_ADDR_TABLE_SLOTS: usize = 256;

static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self> {
        let base = macos::env_nonempty("RUNNER_TEMP")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!("{prefix}-{}-{nanos}-{seq}", std::process::id()));
        fs::create_dir_all(&path)
            .with_context(|| format!("failed to create staging directory {}", path.display()))?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Package `app` into a compressed UDZO `.dmg` containing the app bundle,
/// an `/Applications` drag-to-install symlink, and a clean Finder Icon View `.DS_Store`.
pub fn create_dmg(app: &Path, dmg: &Path, volume_name: &str) -> Result<()> {
    if !app.is_dir() {
        bail!("app bundle directory not found: {}", app.display());
    }
    let app_name = app
        .file_name()
        .and_then(|n| n.to_str())
        .context("app path has no valid UTF-8 file name")?;

    if let Some(parent) = dmg.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    if dmg.exists() {
        fs::remove_file(dmg)?;
    }

    let staging = TempDirGuard::create("apple-ship-dmg")?;
    let staged_app = staging.path().join(app_name);
    macos::run(
        "ditto",
        &[&app.to_string_lossy(), &staged_app.to_string_lossy()],
    )?;

    symlink("/Applications", staging.path().join("Applications"))
        .context("failed to create /Applications symlink in DMG staging directory")?;

    let ds_store = build_ds_store(app_name)?;
    fs::write(staging.path().join(".DS_Store"), ds_store)
        .context("failed to write .DS_Store into DMG staging directory")?;

    macos::run(
        "hdiutil",
        &[
            "create",
            "-volname",
            volume_name,
            "-srcfolder",
            &staging.path().to_string_lossy(),
            "-ov",
            "-format",
            "UDZO",
            &dmg.to_string_lossy(),
        ],
    )?;
    Ok(())
}

enum RecordValue {
    Long(u32),
    Type([u8; 4]),
    Blob(Vec<u8>),
}

struct Record {
    filename: String,
    sid: [u8; 4],
    value: RecordValue,
}

impl Record {
    fn sort_key(&self) -> (Vec<u16>, [u8; 4]) {
        (
            self.filename.to_lowercase().encode_utf16().collect(),
            self.sid,
        )
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        let utf16: Vec<u16> = self.filename.encode_utf16().collect();
        out.extend_from_slice(&(utf16.len() as u32).to_be_bytes());
        for unit in utf16 {
            out.extend_from_slice(&unit.to_be_bytes());
        }
        out.extend_from_slice(&self.sid);
        match &self.value {
            RecordValue::Long(v) => {
                out.extend_from_slice(b"long");
                out.extend_from_slice(&v.to_be_bytes());
            }
            RecordValue::Type(fourcc) => {
                out.extend_from_slice(b"type");
                out.extend_from_slice(fourcc);
            }
            RecordValue::Blob(bytes) => {
                out.extend_from_slice(b"blob");
                out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                out.extend_from_slice(bytes);
            }
        }
    }
}

fn encode_plist_dict(dict: Dictionary) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    plist::to_writer_binary(&mut buf, &Value::Dictionary(dict))
        .context("failed to encode .DS_Store binary plist")?;
    Ok(buf)
}

fn build_bwsp_plist() -> Result<Vec<u8>> {
    let mut dict = Dictionary::new();
    dict.insert("ContainerShowSidebar".into(), Value::Boolean(false));
    dict.insert("ShowPathbar".into(), Value::Boolean(false));
    dict.insert("ShowSidebar".into(), Value::Boolean(false));
    dict.insert("ShowStatusBar".into(), Value::Boolean(false));
    dict.insert("ShowTabView".into(), Value::Boolean(false));
    dict.insert("ShowToolbar".into(), Value::Boolean(false));
    dict.insert("SidebarWidth".into(), Value::Integer(0.into()));
    dict.insert("WindowBounds".into(), Value::String(WINDOW_BOUNDS.into()));
    encode_plist_dict(dict)
}

fn build_fwi0_blob() -> Vec<u8> {
    let mut buf = Vec::with_capacity(16);
    buf.extend_from_slice(&FWI0_TOP.to_be_bytes());
    buf.extend_from_slice(&FWI0_LEFT.to_be_bytes());
    buf.extend_from_slice(&FWI0_BOTTOM.to_be_bytes());
    buf.extend_from_slice(&FWI0_RIGHT.to_be_bytes());
    buf.extend_from_slice(b"icnv");
    buf.extend_from_slice(&0u32.to_be_bytes());
    buf
}

fn build_icvp_plist() -> Result<Vec<u8>> {
    let mut dict = Dictionary::new();
    dict.insert("arrangeBy".into(), Value::String("none".into()));
    dict.insert("backgroundColorBlue".into(), Value::Real(1.0));
    dict.insert("backgroundColorGreen".into(), Value::Real(1.0));
    dict.insert("backgroundColorRed".into(), Value::Real(1.0));
    dict.insert("backgroundType".into(), Value::Integer(0.into()));
    dict.insert("gridOffsetX".into(), Value::Real(0.0));
    dict.insert("gridOffsetY".into(), Value::Real(0.0));
    dict.insert("gridSpacing".into(), Value::Real(100.0));
    dict.insert("iconSize".into(), Value::Real(128.0));
    dict.insert("labelOnBottom".into(), Value::Boolean(true));
    dict.insert("scrollPositionX".into(), Value::Real(0.0));
    dict.insert("scrollPositionY".into(), Value::Real(0.0));
    dict.insert("showIconPreview".into(), Value::Boolean(true));
    dict.insert("showItemInfo".into(), Value::Boolean(false));
    dict.insert("textSize".into(), Value::Real(13.0));
    dict.insert("viewOptionsVersion".into(), Value::Integer(1.into()));
    encode_plist_dict(dict)
}

fn build_iloc_blob(x: u32, y: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16);
    buf.extend_from_slice(&x.to_be_bytes());
    buf.extend_from_slice(&y.to_be_bytes());
    buf.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00]);
    buf
}

fn pack_block_addr(offset: u32, size_log2: u32) -> u32 {
    debug_assert_eq!(offset & 0x1F, 0);
    debug_assert!(size_log2 < 32);
    offset | size_log2
}

/// Build a minimal, valid macOS `.DS_Store` (`Bud1`) file with a single leaf B-tree node
/// configuring a compact, chrome-free Icon View window with `app_name` and `Applications`.
pub(crate) fn build_ds_store(app_name: &str) -> Result<Vec<u8>> {
    let mut records = vec![
        Record {
            filename: ".".into(),
            sid: *b"bwsp",
            value: RecordValue::Blob(build_bwsp_plist()?),
        },
        Record {
            filename: ".".into(),
            sid: *b"fwi0",
            value: RecordValue::Blob(build_fwi0_blob()),
        },
        Record {
            filename: ".".into(),
            sid: *b"icvp",
            value: RecordValue::Blob(build_icvp_plist()?),
        },
        Record {
            filename: ".".into(),
            sid: *b"vSrn",
            value: RecordValue::Long(1),
        },
        Record {
            filename: ".".into(),
            sid: *b"vstl",
            value: RecordValue::Type(*b"icnv"),
        },
        Record {
            filename: app_name.into(),
            sid: *b"Iloc",
            value: RecordValue::Blob(build_iloc_blob(APP_ICON_X, ICON_Y)),
        },
        Record {
            filename: "Applications".into(),
            sid: *b"Iloc",
            value: RecordValue::Blob(build_iloc_blob(APPLICATIONS_ICON_X, ICON_Y)),
        },
    ];
    records.sort_by_key(Record::sort_key);

    let mut leaf = Vec::new();
    leaf.extend_from_slice(&0u32.to_be_bytes()); // P = 0 (leaf node)
    leaf.extend_from_slice(&(records.len() as u32).to_be_bytes());
    for rec in &records {
        rec.write_to(&mut leaf);
    }
    if leaf.len() > LEAF_PAGE_SIZE {
        bail!(
            ".DS_Store leaf node ({} bytes) exceeds page size ({LEAF_PAGE_SIZE} bytes)",
            leaf.len()
        );
    }

    let mut buddy = vec![0u8; BUDDY_TOTAL_SIZE];

    // [0x0000..0x0020): Bud1 header block (all buddy offsets are relative to file byte 4).
    let hdr = BUDDY_HEADER_OFFSET as usize;
    buddy[hdr..hdr + 4].copy_from_slice(b"Bud1");
    buddy[hdr + 4..hdr + 8].copy_from_slice(&ALLOC_OFFSET.to_be_bytes());
    buddy[hdr + 8..hdr + 12].copy_from_slice(&(ALLOC_SIZE as u32).to_be_bytes());
    // Finder rejects the .DS_Store unless the backup offset matches the primary offset.
    buddy[hdr + 12..hdr + 16].copy_from_slice(&ALLOC_OFFSET.to_be_bytes());
    debug_assert_eq!(BUDDY_HEADER_SIZE_LOG2, 5);

    // [0x0020..0x0040): Block 1 — DSDB superblock.
    let dsdb = DSDB_OFFSET as usize;
    buddy[dsdb..dsdb + 4].copy_from_slice(&2u32.to_be_bytes()); // root_node
    buddy[dsdb + 4..dsdb + 8].copy_from_slice(&0u32.to_be_bytes()); // levels (0 = root is leaf)
    buddy[dsdb + 8..dsdb + 12].copy_from_slice(&(records.len() as u32).to_be_bytes());
    buddy[dsdb + 12..dsdb + 16].copy_from_slice(&1u32.to_be_bytes()); // num_nodes
    buddy[dsdb + 16..dsdb + 20].copy_from_slice(&(LEAF_PAGE_SIZE as u32).to_be_bytes());

    // [0x1000..0x2000): Block 2 — B-tree leaf node.
    let leaf_start = LEAF_OFFSET as usize;
    buddy[leaf_start..leaf_start + leaf.len()].copy_from_slice(&leaf);

    // [0x2000..0x2800): Block 0 — Allocator bookkeeping block.
    let mut alloc = Vec::with_capacity(ALLOC_SIZE);
    alloc.extend_from_slice(&3u32.to_be_bytes()); // block_count
    alloc.extend_from_slice(&0u32.to_be_bytes()); // unknown
    let block_addrs = [
        pack_block_addr(ALLOC_OFFSET, ALLOC_SIZE_LOG2),
        pack_block_addr(DSDB_OFFSET, DSDB_SIZE_LOG2),
        pack_block_addr(LEAF_OFFSET, LEAF_SIZE_LOG2),
    ];
    for addr in block_addrs {
        alloc.extend_from_slice(&addr.to_be_bytes());
    }
    alloc.resize(alloc.len() + (BLOCK_ADDR_TABLE_SLOTS - block_addrs.len()) * 4, 0);

    // Table of contents: single entry "DSDB" -> block 1.
    alloc.extend_from_slice(&1u32.to_be_bytes());
    alloc.push(4);
    alloc.extend_from_slice(b"DSDB");
    alloc.extend_from_slice(&1u32.to_be_bytes());

    // 32 freelists partitioning the remainder of [0, 2^31) with zero gaps or overlaps.
    for k in 0u32..32 {
        let offsets: &[u32] = match k {
            6 => &[0x0040],
            7 => &[0x0080],
            8 => &[0x0100],
            9 => &[0x0200],
            10 => &[0x0400],
            11 => &[0x0800, 0x2800],
            12 => &[0x3000],
            14..=30 => &[1u32 << k],
            _ => &[],
        };
        alloc.extend_from_slice(&(offsets.len() as u32).to_be_bytes());
        for &off in offsets {
            alloc.extend_from_slice(&off.to_be_bytes());
        }
    }
    if alloc.len() > ALLOC_SIZE {
        bail!(
            ".DS_Store allocator block ({} bytes) exceeds allocated size ({ALLOC_SIZE} bytes)",
            alloc.len()
        );
    }
    let alloc_start = ALLOC_OFFSET as usize;
    buddy[alloc_start..alloc_start + alloc.len()].copy_from_slice(&alloc);

    let mut out = Vec::with_capacity(4 + BUDDY_TOTAL_SIZE);
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&buddy);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Debug, PartialEq)]
    enum ParsedValue {
        Long(u32),
        Type([u8; 4]),
        Blob(Vec<u8>),
    }

    struct ParsedDsStore {
        root_off: u32,
        root_size: u32,
        root_off2: u32,
        block_addrs: Vec<u32>,
        toc: BTreeMap<String, u32>,
        freelists: Vec<Vec<u32>>,
        dsdb: (u32, u32, u32, u32, u32),
        records: Vec<(String, [u8; 4], ParsedValue)>,
    }

    fn read_u32_be(bytes: &[u8], off: usize) -> u32 {
        u32::from_be_bytes(bytes[off..off + 4].try_into().unwrap())
    }

    fn read_u16_be(bytes: &[u8], off: usize) -> u16 {
        u16::from_be_bytes(bytes[off..off + 2].try_into().unwrap())
    }

    fn parse_ds_store(bytes: &[u8]) -> ParsedDsStore {
        assert_eq!(read_u32_be(bytes, 0), 1);
        let buddy = &bytes[4..];
        assert_eq!(&buddy[0..4], b"Bud1");
        let root_off = read_u32_be(buddy, 4);
        let root_size = read_u32_be(buddy, 8);
        let root_off2 = read_u32_be(buddy, 12);

        let ro = &buddy[root_off as usize..(root_off + root_size) as usize];
        let count = read_u32_be(ro, 0) as usize;
        assert_eq!(read_u32_be(ro, 4), 0);
        let mut block_addrs = Vec::with_capacity(count);
        for i in 0..count {
            block_addrs.push(read_u32_be(ro, 8 + i * 4));
        }

        let padded = count.div_ceil(BLOCK_ADDR_TABLE_SLOTS) * BLOCK_ADDR_TABLE_SLOTS;
        let mut pos = 8 + padded * 4;
        let toc_count = read_u32_be(ro, pos) as usize;
        pos += 4;
        let mut toc = BTreeMap::new();
        for _ in 0..toc_count {
            let nlen = ro[pos] as usize;
            pos += 1;
            let name = std::str::from_utf8(&ro[pos..pos + nlen])
                .unwrap()
                .to_string();
            pos += nlen;
            let blk = read_u32_be(ro, pos);
            pos += 4;
            toc.insert(name, blk);
        }

        let mut freelists = Vec::with_capacity(32);
        for _ in 0..32 {
            let fc = read_u32_be(ro, pos) as usize;
            pos += 4;
            let mut list = Vec::with_capacity(fc);
            for _ in 0..fc {
                list.push(read_u32_be(ro, pos));
                pos += 4;
            }
            freelists.push(list);
        }
        assert!(pos <= root_size as usize);

        let dsdb_addr = block_addrs[toc["DSDB"] as usize];
        let dsdb_off = (dsdb_addr & !0x1F) as usize;
        let dsdb_sz = 1usize << (dsdb_addr & 0x1F);
        let dsdb_blk = &buddy[dsdb_off..dsdb_off + dsdb_sz];
        let dsdb = (
            read_u32_be(dsdb_blk, 0),
            read_u32_be(dsdb_blk, 4),
            read_u32_be(dsdb_blk, 8),
            read_u32_be(dsdb_blk, 12),
            read_u32_be(dsdb_blk, 16),
        );

        let leaf_addr = block_addrs[dsdb.0 as usize];
        let leaf_off = (leaf_addr & !0x1F) as usize;
        let leaf_sz = 1usize << (leaf_addr & 0x1F);
        let leaf = &buddy[leaf_off..leaf_off + leaf_sz];
        assert_eq!(read_u32_be(leaf, 0), 0); // leaf node
        let rec_count = read_u32_be(leaf, 4) as usize;
        let mut cursor = 8;
        let mut records = Vec::with_capacity(rec_count);
        for _ in 0..rec_count {
            let flen = read_u32_be(leaf, cursor) as usize;
            cursor += 4;
            let mut units = Vec::with_capacity(flen);
            for _ in 0..flen {
                units.push(read_u16_be(leaf, cursor));
                cursor += 2;
            }
            let filename = String::from_utf16(&units).unwrap();
            let sid: [u8; 4] = leaf[cursor..cursor + 4].try_into().unwrap();
            cursor += 4;
            let dtype: [u8; 4] = leaf[cursor..cursor + 4].try_into().unwrap();
            cursor += 4;
            let value = match &dtype {
                b"long" => {
                    let v = read_u32_be(leaf, cursor);
                    cursor += 4;
                    ParsedValue::Long(v)
                }
                b"type" => {
                    let v: [u8; 4] = leaf[cursor..cursor + 4].try_into().unwrap();
                    cursor += 4;
                    ParsedValue::Type(v)
                }
                b"blob" => {
                    let blen = read_u32_be(leaf, cursor) as usize;
                    cursor += 4;
                    let v = leaf[cursor..cursor + blen].to_vec();
                    cursor += blen;
                    ParsedValue::Blob(v)
                }
                other => panic!("unexpected dtype: {other:?}"),
            };
            records.push((filename, sid, value));
        }

        ParsedDsStore {
            root_off,
            root_size,
            root_off2,
            block_addrs,
            toc,
            freelists,
            dsdb,
            records,
        }
    }

    #[test]
    fn builds_valid_ds_store_for_tensamo() {
        let bytes = build_ds_store("Tensamo.app").unwrap();
        assert_eq!(bytes.len(), 4 + BUDDY_TOTAL_SIZE);

        let parsed = parse_ds_store(&bytes);
        assert_eq!(parsed.root_off, 0x2000);
        assert_eq!(parsed.root_off2, parsed.root_off);
        assert_eq!(parsed.root_size, 0x0800);
        assert_eq!(parsed.block_addrs, vec![0x200B, 0x0025, 0x100C]);
        assert_eq!(parsed.toc.get("DSDB"), Some(&1));
        assert_eq!(parsed.dsdb, (2, 0, 7, 1, 0x1000));

        // Verify allocated blocks + header + all 32 freelists form an exact disjoint partition of [0, 2^31).
        let mut ranges: Vec<(u64, u64)> = vec![(0, 0x20)];
        for &addr in &parsed.block_addrs {
            let start = u64::from(addr & !0x1F);
            let size = 1u64 << (addr & 0x1F);
            ranges.push((start, start + size));
        }
        for (k, list) in parsed.freelists.iter().enumerate() {
            let size = 1u64 << k;
            for &off in list {
                let start = u64::from(off);
                assert_eq!(start % size, 0, "misaligned freelist entry 2^{k} @ {off:#x}");
                ranges.push((start, start + size));
            }
        }
        ranges.sort_unstable();
        let mut expected_start = 0u64;
        for (start, end) in ranges {
            assert_eq!(
                start, expected_start,
                "gap or overlap before [{start:#x}, {end:#x}), expected {expected_start:#x}"
            );
            expected_start = end;
        }
        assert_eq!(expected_start, 1u64 << 31);

        // Verify strict case-insensitive UTF-16 sort order.
        let sort_keys: Vec<(Vec<u16>, [u8; 4])> = parsed
            .records
            .iter()
            .map(|(f, s, _)| (f.to_lowercase().encode_utf16().collect(), *s))
            .collect();
        for pair in sort_keys.windows(2) {
            assert!(pair[0] < pair[1], "records out of order: {pair:?}");
        }

        // Verify each record payload.
        assert_eq!(parsed.records.len(), 7);
        let find = |fname: &str, sid: &[u8; 4]| -> &ParsedValue {
            &parsed
                .records
                .iter()
                .find(|(f, s, _)| f == fname && s == sid)
                .unwrap()
                .2
        };

        let ParsedValue::Blob(bwsp_raw) = find(".", b"bwsp") else {
            panic!("bwsp must be a blob");
        };
        let bwsp = Value::from_reader(std::io::Cursor::new(bwsp_raw.as_slice()))
            .unwrap()
            .into_dictionary()
            .unwrap();
        assert_eq!(
            bwsp.get("WindowBounds").and_then(Value::as_string),
            Some("{{200, 300}, {540, 360}}")
        );
        assert_eq!(
            bwsp.get("ContainerShowSidebar").and_then(Value::as_boolean),
            Some(false)
        );
        assert_eq!(
            bwsp.get("ShowPathbar").and_then(Value::as_boolean),
            Some(false)
        );
        assert_eq!(
            bwsp.get("ShowSidebar").and_then(Value::as_boolean),
            Some(false)
        );
        assert_eq!(
            bwsp.get("ShowStatusBar").and_then(Value::as_boolean),
            Some(false)
        );
        assert_eq!(
            bwsp.get("ShowTabView").and_then(Value::as_boolean),
            Some(false)
        );
        assert_eq!(
            bwsp.get("ShowToolbar").and_then(Value::as_boolean),
            Some(false)
        );
        assert_eq!(
            bwsp.get("SidebarWidth").and_then(Value::as_unsigned_integer),
            Some(0)
        );

        let ParsedValue::Blob(fwi0_raw) = find(".", b"fwi0") else {
            panic!("fwi0 must be a blob");
        };
        assert_eq!(fwi0_raw.len(), 16);
        assert_eq!(read_u16_be(fwi0_raw, 0), 200);
        assert_eq!(read_u16_be(fwi0_raw, 2), 200);
        assert_eq!(read_u16_be(fwi0_raw, 4), 560);
        assert_eq!(read_u16_be(fwi0_raw, 6), 740);
        assert_eq!(&fwi0_raw[8..12], b"icnv");
        assert_eq!(read_u32_be(fwi0_raw, 12), 0);

        let ParsedValue::Blob(icvp_raw) = find(".", b"icvp") else {
            panic!("icvp must be a blob");
        };
        let icvp = Value::from_reader(std::io::Cursor::new(icvp_raw.as_slice()))
            .unwrap()
            .into_dictionary()
            .unwrap();
        assert_eq!(
            icvp.get("arrangeBy").and_then(Value::as_string),
            Some("none")
        );
        assert_eq!(
            icvp.get("backgroundType")
                .and_then(Value::as_unsigned_integer),
            Some(0)
        );
        assert_eq!(icvp.get("iconSize").and_then(Value::as_real), Some(128.0));
        assert_eq!(icvp.get("textSize").and_then(Value::as_real), Some(13.0));
        assert_eq!(icvp.get("gridSpacing").and_then(Value::as_real), Some(100.0));
        assert_eq!(
            icvp.get("labelOnBottom").and_then(Value::as_boolean),
            Some(true)
        );
        assert_eq!(
            icvp.get("showIconPreview").and_then(Value::as_boolean),
            Some(true)
        );
        assert_eq!(
            icvp.get("showItemInfo").and_then(Value::as_boolean),
            Some(false)
        );
        assert_eq!(
            icvp.get("viewOptionsVersion")
                .and_then(Value::as_unsigned_integer),
            Some(1)
        );

        assert_eq!(find(".", b"vSrn"), &ParsedValue::Long(1));
        assert_eq!(find(".", b"vstl"), &ParsedValue::Type(*b"icnv"));

        let ParsedValue::Blob(app_iloc) = find("Tensamo.app", b"Iloc") else {
            panic!("app Iloc must be a blob");
        };
        assert_eq!(app_iloc.len(), 16);
        assert_eq!(read_u32_be(app_iloc, 0), 150);
        assert_eq!(read_u32_be(app_iloc, 4), 158);
        assert_eq!(
            &app_iloc[8..16],
            &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00]
        );

        let ParsedValue::Blob(apps_iloc) = find("Applications", b"Iloc") else {
            panic!("Applications Iloc must be a blob");
        };
        assert_eq!(apps_iloc.len(), 16);
        assert_eq!(read_u32_be(apps_iloc, 0), 390);
        assert_eq!(read_u32_be(apps_iloc, 4), 158);
        assert_eq!(
            &apps_iloc[8..16],
            &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00]
        );
    }

    #[test]
    fn sorts_edge_case_app_names_case_insensitively() {
        let cases = [
            ("1Password.app", vec![".", "1Password.app", "Applications"]),
            ("alpha.app", vec![".", "alpha.app", "Applications"]),
            ("Zed.app", vec![".", "Applications", "Zed.app"]),
            ("Café.app", vec![".", "Applications", "Café.app"]),
        ];
        for (app_name, expected_order) in cases {
            let bytes = build_ds_store(app_name).unwrap();
            let parsed = parse_ds_store(&bytes);
            let mut deduped = Vec::new();
            for (name, _, _) in &parsed.records {
                if deduped.last().map(String::as_str) != Some(name.as_str()) {
                    deduped.push(name.clone());
                }
            }
            assert_eq!(deduped, expected_order, "unexpected order for {app_name}");
            let keys: Vec<(Vec<u16>, [u8; 4])> = parsed
                .records
                .iter()
                .map(|(f, s, _)| (f.to_lowercase().encode_utf16().collect(), *s))
                .collect();
            for pair in keys.windows(2) {
                assert!(pair[0] < pair[1], "keys out of order for {app_name}: {pair:?}");
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn create_dmg_preserves_bundle_adds_applications_symlink_and_ds_store() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        struct MountGuard(PathBuf);
        impl Drop for MountGuard {
            fn drop(&mut self) {
                let status = Command::new("hdiutil")
                    .args(["detach", &self.0.to_string_lossy()])
                    .output();
                let ok = status.as_ref().is_ok_and(|o| o.status.success());
                if !ok {
                    let _ = Command::new("hdiutil")
                        .args(["detach", "-force", &self.0.to_string_lossy()])
                        .output();
                }
            }
        }

        let work = tempfile::tempdir().unwrap();
        let app = work.path().join("Dummy.app");
        let macos_dir = app.join("Contents/MacOS");
        let versions_dir = app.join("Contents/Frameworks/Foo.framework/Versions");
        fs::create_dir_all(&macos_dir).unwrap();
        fs::create_dir_all(versions_dir.join("A")).unwrap();
        fs::write(
            app.join("Contents/Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleName</key><string>Dummy</string></dict></plist>
"#,
        )
        .unwrap();
        let exe = macos_dir.join("Dummy");
        fs::write(&exe, "#!/bin/sh\necho ok\n").unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        symlink("A", versions_dir.join("Current")).unwrap();

        let dmg = work.path().join("Dummy.dmg");
        create_dmg(&app, &dmg, "Dummy").unwrap();
        assert!(dmg.is_file());

        let mountpoint = work.path().join("mnt");
        fs::create_dir_all(&mountpoint).unwrap();
        let _guard = MountGuard(mountpoint.clone());
        let attach = Command::new("hdiutil")
            .args([
                "attach",
                "-readonly",
                "-nobrowse",
                "-noautoopen",
                "-mountpoint",
                &mountpoint.to_string_lossy(),
                &dmg.to_string_lossy(),
            ])
            .output()
            .unwrap();
        assert!(
            attach.status.success(),
            "hdiutil attach failed: {}",
            String::from_utf8_lossy(&attach.stderr)
        );

        assert!(mountpoint.join("Dummy.app/Contents/Info.plist").is_file());
        let current_link =
            mountpoint.join("Dummy.app/Contents/Frameworks/Foo.framework/Versions/Current");
        assert!(fs::symlink_metadata(&current_link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_link(&current_link).unwrap(), Path::new("A"));

        let apps_link = mountpoint.join("Applications");
        assert!(fs::symlink_metadata(&apps_link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_link(&apps_link).unwrap(), Path::new("/Applications"));

        let ds_store_path = mountpoint.join(".DS_Store");
        assert!(ds_store_path.is_file());
        assert_eq!(fs::read(&ds_store_path).unwrap(), build_ds_store("Dummy.app").unwrap());
    }
}
