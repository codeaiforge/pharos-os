//! Host tests: SHA-256 vectors, round trips, every slot corruption, the
//! allocation rule, crash consistency at every write, and fuzzing.

extern crate std;

use super::*;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

/// A write or a flush, in order.
#[derive(Clone)]
enum Op {
    Write(u64, Box<Block>),
    Flush,
}

/// A RAM device that logs every write and flush (unless `logging` is
/// off) and counts the blocks read.
#[derive(Clone)]
struct Mem {
    data: Vec<u8>,
    log: Vec<Op>,
    logging: bool,
    reads: u64,
}

impl Mem {
    fn new(blocks: u64) -> Self {
        Self {
            data: vec![0; blocks as usize * BLOCK],
            log: Vec::new(),
            logging: true,
            reads: 0,
        }
    }
}

impl Device for Mem {
    fn blocks(&self) -> u64 {
        (self.data.len() / BLOCK) as u64
    }
    fn read(&mut self, block: u64, buf: &mut Block) -> Result<(), IoError> {
        let at = block as usize * BLOCK;
        buf.copy_from_slice(self.data.get(at..at + BLOCK).ok_or(IoError)?);
        self.reads += 1;
        Ok(())
    }
    fn write(&mut self, block: u64, buf: &Block) -> Result<(), IoError> {
        let at = block as usize * BLOCK;
        self.data
            .get_mut(at..at + BLOCK)
            .ok_or(IoError)?
            .copy_from_slice(buf);
        if self.logging {
            self.log.push(Op::Write(block, Box::new(*buf)));
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        if self.logging {
            self.log.push(Op::Flush);
        }
        Ok(())
    }
}

/// Everything a store holds: file contents, and each stream's records.
type State = BTreeMap<Vec<u8>, Vec<Vec<u8>>>;

fn state(store: &mut Store<Mem>) -> Result<State, Error> {
    let paths: Vec<Vec<u8>> = store.list(b"").map(<[u8]>::to_vec).collect();
    let mut out = State::new();
    for p in paths {
        let info = store.stat(&p)?;
        let mut items = Vec::new();
        match info.kind {
            Kind::File => {
                let mut buf = vec![0u8; info.len as usize];
                store.read(&p, 0, &mut buf)?;
                items.push(buf);
            }
            Kind::Stream => store.records(&p, |r| items.push(r.to_vec()))?,
        }
        out.insert(p, items);
    }
    Ok(out)
}

fn bytes(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// A store with two files and a stream of three records.
fn sample() -> Store<Mem> {
    let mut s = Store::format(Mem::new(64)).unwrap();
    s.write(b"models/a.bin", &bytes(10_000, 1)).unwrap();
    s.write(b"notes.txt", b"hello").unwrap();
    for r in [&b"one"[..], b"two", &bytes(3000, 9)] {
        s.append(b"audit/log", r).unwrap();
    }
    s
}

#[test]
fn objects_round_trip_through_a_remount() {
    let s = sample();
    let generation = s.generation();
    let before_free = s.free_blocks();
    let mut s = Store::mount(s.into_device()).unwrap();
    assert_eq!(s.generation(), generation);
    assert_eq!(
        s.free_blocks(),
        before_free,
        "both generations still reserved"
    );
    let st = state(&mut s).unwrap();
    assert_eq!(st[&b"models/a.bin"[..]], [bytes(10_000, 1)]);
    assert_eq!(st[&b"notes.txt"[..]], [b"hello".to_vec()]);
    assert_eq!(
        st[&b"audit/log"[..]],
        [b"one".to_vec(), b"two".to_vec(), bytes(3000, 9)]
    );
    let info = s.stat(b"audit/log").unwrap();
    assert_eq!(info.records, 3);
    let h1 = sha256(&[&[0; 32], b"one"]);
    let h2 = sha256(&[&h1, b"two"]);
    assert_eq!(info.head, sha256(&[&h2, &bytes(3000, 9)]), "the chain");
    let mut part = [0u8; 100];
    assert_eq!(s.read(b"models/a.bin", 9_950, &mut part), Ok(50));
    assert_eq!(part[..50], bytes(10_000, 1)[9_950..]);
    assert_eq!(
        s.list(b"models/").collect::<Vec<_>>(),
        [&b"models/a.bin"[..]]
    );
    // Replace, delete, and the errors.
    s.write(b"notes.txt", b"bye").unwrap();
    s.delete(b"models/a.bin").unwrap();
    assert_eq!(s.stat(b"models/a.bin"), Err(Error::NotFound));
    assert_eq!(s.delete(b"models/a.bin"), Err(Error::NotFound));
    assert_eq!(s.write(b"audit/log", b"x"), Err(Error::WrongKind));
    assert_eq!(s.append(b"notes.txt", b"x"), Err(Error::WrongKind));
    assert_eq!(s.append(b"audit/log", b""), Err(Error::TooLarge));
    assert_eq!(
        s.append(b"audit/log", &[1; MAX_RECORD + 1]),
        Err(Error::TooLarge)
    );
    assert_eq!(s.write(b"../x", b"x"), Err(Error::BadPath));
    assert_eq!(s.read(b"audit/log", 0, &mut part), Err(Error::WrongKind));
    let mut s = Store::mount(s.into_device()).unwrap();
    assert_eq!(state(&mut s).unwrap()[&b"notes.txt"[..]], [b"bye".to_vec()]);
    assert_eq!(
        s.write(b"empty", b""),
        Ok(()),
        "an empty file has no blocks"
    );
    assert_eq!(s.read(b"empty", 0, &mut part), Ok(0));
}

#[test]
fn a_full_store_refuses_before_writing_anything() {
    let mut s = Store::format(Mem::new(8)).unwrap();
    let mut dev = s.into_device();
    dev.log.clear();
    s = Store::mount(dev).unwrap();
    // 4 free data blocks after the index: 5 blocks cannot fit.
    assert_eq!(s.write(b"big", &[7; 5 * BLOCK]), Err(Error::NoSpace));
    let dev = s.into_device();
    assert!(dev.log.is_empty(), "nothing written");
    let mut s = Store::mount(dev).unwrap();
    assert_eq!(s.write(b"fits", &[7; 2 * BLOCK]), Ok(()));
}

#[test]
fn long_streams_stay_within_the_extent_limit() {
    let mut s = Store::format(Mem::new(600)).unwrap();
    // Interleave two streams so their tails fragment.
    for i in 0..400u32 {
        let r = bytes(1500, i as u8);
        s.append(b"a", &r).unwrap();
        s.append(b"b", &i.to_le_bytes()).unwrap();
    }
    let mut s = Store::mount(s.into_device()).unwrap();
    let mut n = 0;
    s.records(b"a", |r| {
        assert_eq!(r, bytes(1500, n as u8));
        n += 1;
    })
    .unwrap();
    assert_eq!(n, 400);
    let o = s.object(b"a").unwrap();
    assert!(o.extents.len() <= MAX_EXTENTS);
}

/// Rewrites slot `slot` of `dev` through `f`; `fix` recomputes its CRC.
fn edit_slot(dev: &mut Mem, slot: u64, fix: bool, f: impl FnOnce(&mut [u8])) {
    let at = slot as usize * BLOCK;
    f(&mut dev.data[at..at + BLOCK]);
    if fix {
        let crc = crc32(&dev.data[at..at + SB_CRC]);
        dev.data[at + SB_CRC..at + SB_CRC + 4].copy_from_slice(&crc.to_le_bytes());
    }
}

/// Replaces the index of the current slot with `f(index)`, fixing both
/// CRCs, so the corruption reaches the index checks.
fn edit_index(dev: &mut Mem, slot: u64, f: impl FnOnce(&mut Vec<u8>)) {
    let sb = slot as usize * BLOCK;
    let start = u64_at(&dev.data, sb + 32) as usize;
    let len = u32_at(&dev.data, sb + 44) as usize;
    let mut index = dev.data[start * BLOCK..start * BLOCK + len].to_vec();
    f(&mut index);
    assert!(index.len() <= BLOCK, "test indexes fit one block");
    dev.data[start * BLOCK..start * BLOCK + BLOCK].fill(0);
    dev.data[start * BLOCK..start * BLOCK + index.len()].copy_from_slice(&index);
    let crc = crc32(&index);
    edit_slot(dev, slot, true, |b| {
        b[44..48].copy_from_slice(&(index.len() as u32).to_le_bytes());
        b[48..52].copy_from_slice(&crc.to_le_bytes());
    });
}

#[test]
fn every_slot_corruption_is_detected_with_its_error() {
    use SlotError::*;
    let s = sample();
    let slot = s.slot;
    let good = s.into_device();
    let check = |what: &str, want: SlotError, f: &dyn Fn(&mut Mem)| {
        let mut dev = good.clone();
        f(&mut dev);
        assert_eq!(read_slot(&mut dev, slot).map(|_| ()), Err(want), "{what}");
    };
    check("magic", BadMagic, &|d| {
        edit_slot(d, slot, true, |b| b[0] = b'X')
    });
    check("version", BadVersion, &|d| {
        edit_slot(d, slot, true, |b| b[8] = 2)
    });
    check("block size", BadBlockSize, &|d| {
        edit_slot(d, slot, true, |b| b[13] = 0x20)
    });
    check("slot CRC", SlotCrc, &|d| {
        edit_slot(d, slot, false, |b| b[20] ^= 1)
    });
    check("total blocks", OutOfRange, &|d| {
        edit_slot(d, slot, true, |b| {
            b[24..32].copy_from_slice(&1000u64.to_le_bytes())
        })
    });
    check("index start", OutOfRange, &|d| {
        edit_slot(d, slot, true, |b| {
            b[32..40].copy_from_slice(&1u64.to_le_bytes())
        })
    });
    check("index length", OutOfRange, &|d| {
        edit_slot(d, slot, true, |b| {
            b[44..48].copy_from_slice(&5000u32.to_le_bytes())
        })
    });
    check("index CRC", IndexCrc, &|d| {
        edit_slot(d, slot, true, |b| b[48] ^= 1)
    });
    check("index truncated", Truncated, &|d| {
        edit_index(d, slot, |i| i.truncate(i.len() - 3))
    });
    check("index trailing bytes", Truncated, &|d| {
        edit_index(d, slot, |i| i.extend_from_slice(&[0; 4]))
    });
    check("object count", TooManyObjects, &|d| {
        edit_index(d, slot, |i| i[..4].copy_from_slice(&5000u32.to_le_bytes()))
    });
    // Entries are sorted: "audit/log", "models/a.bin", "notes.txt".
    let first_path = 5;
    check("path", BadPath, &|d| {
        edit_index(d, slot, |i| i[first_path] = b'/')
    });
    check("order", Unsorted, &|d| {
        edit_index(d, slot, |i| i[first_path] = b'z')
    });
    let kind = first_path + 9;
    check("kind", BadKind, &|d| edit_index(d, slot, |i| i[kind] = 3));
    // Stream entry: kind, len 8, crc 4, records 8, head 32, extent count.
    let extents = kind + 1 + 8 + 4 + 8 + 32;
    check("extent count", TooManyExtents, &|d| {
        edit_index(d, slot, |i| {
            i[extents..extents + 2].copy_from_slice(&65u16.to_le_bytes())
        })
    });
    let first = extents + 2;
    check("extent in a superblock", BadExtent, &|d| {
        edit_index(d, slot, |i| {
            i[first..first + 8].copy_from_slice(&1u64.to_le_bytes())
        })
    });
    check("extent past the end", BadExtent, &|d| {
        edit_index(d, slot, |i| {
            i[first..first + 8].copy_from_slice(&64u64.to_le_bytes())
        })
    });
    check("empty extent", BadExtent, &|d| {
        edit_index(d, slot, |i| i[first + 8..first + 12].fill(0))
    });
    check("length", LengthMismatch, &|d| {
        edit_index(d, slot, |i| {
            i[kind + 1..kind + 9].copy_from_slice(&50_000u64.to_le_bytes())
        })
    });
    let index_start = u64_at(&good.data, slot as usize * BLOCK + 32);
    check("block shared with the index", SharedBlock, &|d| {
        edit_index(d, slot, |i| {
            i[first..first + 8].copy_from_slice(&index_start.to_le_bytes())
        })
    });
    // Mount reports both slots when neither is valid.
    let mut dev = good.clone();
    edit_slot(&mut dev, 0, false, |b| b[0] = 0);
    edit_slot(&mut dev, 1, false, |b| b[0] = 0);
    assert!(matches!(
        Store::mount(dev),
        Err(Error::NoStore(BadMagic, BadMagic))
    ));
}

#[test]
fn an_altered_chain_value_is_detected() {
    let mut s = Store::format(Mem::new(16)).unwrap();
    // Two blocks: the first record's block is not the tail.
    s.append(b"log", &bytes(3000, 1)).unwrap();
    s.append(b"log", &bytes(3000, 2)).unwrap();
    let first = s.object(b"log").unwrap().extents[0].start as usize;
    let mut dev = s.into_device();
    dev.data[first * BLOCK + 8] ^= 1; // the first record's stored chain value
    let mut s = Store::mount(dev).unwrap();
    assert_eq!(s.records(b"log", |_| {}), Err(Error::Corrupt));
}

#[test]
fn corrupted_content_fails_its_checks() {
    let s = sample();
    let o = s.object(b"models/a.bin").unwrap().extents[0];
    let tail = *s.object(b"audit/log").unwrap().extents.last().unwrap();
    let mut dev = s.into_device();
    dev.data[o.start as usize * BLOCK + 7] ^= 1;
    dev.data[(tail.start + u64::from(tail.count) - 1) as usize * BLOCK + 45] ^= 1;
    let mut s = Store::mount(dev).unwrap();
    let mut buf = vec![0u8; 10_000];
    assert_eq!(s.read(b"models/a.bin", 0, &mut buf), Err(Error::Corrupt));
    assert_eq!(s.records(b"audit/log", |_| {}), Err(Error::Corrupt));
    assert_eq!(
        s.append(b"audit/log", b"more"),
        Err(Error::Corrupt),
        "a bad tail is not copied"
    );
    let mut buf = [0u8; 10];
    assert_eq!(
        s.read(b"models/a.bin", 0, &mut buf),
        Ok(10),
        "partial reads are not checked"
    );
}

#[test]
fn commits_never_write_blocks_of_the_two_newest_generations() {
    let mut s = Store::format(Mem::new(200)).unwrap();
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for round in 0..300 {
        let protected: BTreeSet<u64> = (0..s.used.len() as u64)
            .filter(|&b| s.used[b as usize])
            .collect();
        let mut dev = s.into_device();
        dev.log.clear();
        s = Store::mount(dev).unwrap();
        let path = [b'a' + (next() % 6) as u8];
        let result = match next() % 4 {
            0 => s.write(&path, &bytes((next() % 20_000) as usize, round as u8)),
            1 | 2 => s
                .append(b"log", &bytes(1 + (next() % 2000) as usize, round as u8))
                .map(|_| ()),
            _ => s.delete(&path),
        };
        assert!(
            matches!(result, Ok(()) | Err(Error::NotFound | Error::NoSpace)),
            "{result:?}"
        );
        let dev = s.into_device();
        for op in &dev.log {
            if let Op::Write(b, _) = op {
                assert!(
                    *b < 2 || !protected.contains(b),
                    "round {round}: block {b} was live"
                );
            }
        }
        s = Store::mount(dev).unwrap();
    }
}

/// The image after a crash during `log` (applied to `base`) at write
/// `cut`: writes before the last flush before `cut` are durable; of the
/// writes after it, `mode` picks which reached the disk: all, none, the
/// last, the first, all but the first (a cache that reordered), or all with
/// the last torn (its first half lands).
fn crashed(base: &Mem, log: &[Op], cut: usize, mode: u8) -> Mem {
    let mut dev = base.clone();
    let writes: Vec<(usize, &Op)> = log
        .iter()
        .enumerate()
        .filter(|(_, o)| matches!(o, Op::Write(..)))
        .collect();
    let cut_at = writes.get(cut).map_or(log.len(), |(i, _)| *i);
    let last_flush = log[..cut_at]
        .iter()
        .rposition(|o| matches!(o, Op::Flush))
        .map_or(0, |i| i + 1);
    let put = |dev: &mut Mem, op: &Op, half: bool| {
        if let Op::Write(b, data) = op {
            let at = *b as usize * BLOCK;
            let n = if half { BLOCK / 2 } else { BLOCK };
            dev.data[at..at + n].copy_from_slice(&data[..n]);
        }
    };
    for op in &log[..last_flush] {
        put(&mut dev, op, false);
    }
    let pending: Vec<&Op> = log[last_flush..cut_at]
        .iter()
        .filter(|o| matches!(o, Op::Write(..)))
        .collect();
    match mode {
        0 => pending.iter().for_each(|op| put(&mut dev, op, false)),
        1 => {}
        2 => pending
            .last()
            .into_iter()
            .for_each(|op| put(&mut dev, op, false)),
        3 => pending
            .first()
            .into_iter()
            .for_each(|op| put(&mut dev, op, false)),
        4 => pending
            .iter()
            .skip(1)
            .for_each(|op| put(&mut dev, op, false)),
        _ => {
            if let Some((last, rest)) = pending.split_last() {
                rest.iter().for_each(|op| put(&mut dev, op, false));
                put(&mut dev, last, true);
            }
        }
    }
    dev
}

/// Runs `op` on a store holding `sample()`'s contents and checks that a
/// crash at every write, in every mode, mounts as the old or new state.
fn check_crashes(name: &str, op: impl Fn(&mut Store<Mem>) -> Result<(), Error>) {
    let base = sample().into_device();
    let mut s = Store::mount(base.clone()).unwrap();
    let old = state(&mut s).unwrap();
    let mut dev = s.into_device();
    dev.log.clear();
    let mut s = Store::mount(dev).unwrap();
    op(&mut s).unwrap();
    let new = state(&mut s).unwrap();
    assert_ne!(old, new, "{name}: the operation changes something");
    let log = s.into_device().log;
    let writes = log.iter().filter(|o| matches!(o, Op::Write(..))).count();
    assert!(
        log.iter().filter(|o| matches!(o, Op::Flush)).count() >= 2,
        "{name}: two flushes"
    );
    for cut in 0..=writes {
        for mode in 0..6 {
            let mut s = Store::mount(crashed(&base, &log, cut, mode))
                .unwrap_or_else(|e| panic!("{name}: cut {cut} mode {mode}: {e}"));
            let got =
                state(&mut s).unwrap_or_else(|e| panic!("{name}: cut {cut} mode {mode}: {e}"));
            assert!(
                got == old || got == new,
                "{name}: cut {cut} mode {mode}: a mixed state"
            );
            // After recovery the store keeps working.
            s.write(b"after", b"ok").unwrap();
            let s = Store::mount(s.into_device()).unwrap();
            assert!(s.stat(b"after").is_ok());
        }
    }
}

#[test]
fn a_crash_at_any_write_leaves_the_old_or_the_new_state() {
    check_crashes("write a new file", |s| s.write(b"new", &bytes(9000, 3)));
    check_crashes("replace a file", |s| s.write(b"notes.txt", &bytes(5000, 4)));
    check_crashes("append into the tail", |s| {
        s.append(b"audit/log", b"four").map(|_| ())
    });
    check_crashes("append a new block", |s| {
        s.append(b"audit/log", &bytes(3500, 5)).map(|_| ())
    });
    check_crashes("delete", |s| s.delete(b"models/a.bin"));
}

#[test]
fn fuzzed_images_never_panic() {
    let mut s = Store::format(Mem::new(10)).unwrap();
    s.write(b"f", &bytes(5000, 1)).unwrap();
    s.append(b"s", b"record").unwrap();
    let good = s.into_device().data;
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut mounted = 0;
    for _ in 0..100_000 {
        let mut data = good.clone();
        for _ in 0..1 + next() % 8 {
            // Mostly the superblocks and the index blocks.
            let block = if next() % 4 == 0 {
                next() % 10
            } else {
                next() % 6
            };
            let at = block as usize * BLOCK + (next() % 64) as usize;
            data[at] = next() as u8;
        }
        if let Ok(mut s) = Store::mount(Mem {
            data,
            ..Mem::new(0)
        }) {
            mounted += 1;
            let _ = state(&mut s);
            let _ = s.append(b"s", b"x");
        }
    }
    assert!(mounted > 0, "some mutations leave a valid slot");
}

#[test]
fn writes_leave_the_audit_reserve() {
    // 64 blocks: 62 after the superblocks, 7 kept (D-046).
    let mut s = Store::format(Mem::new(64)).unwrap();
    let block = [7u8; BLOCK];
    let mut n = 0;
    while s.leaves_reserve(format!("data/{n}").as_bytes(), BLOCK as u64) {
        s.write(format!("data/{n}").as_bytes(), &block).unwrap();
        n += 1;
    }
    assert!(n > 10, "most of the store is usable: {n}");
    assert!(s.free_blocks() >= 62 / RESERVE_PART, "the reserve is free");
    // The audit trail may still use it.
    assert!(s.append(b"audit/log/1", b"record").is_ok());
    // Rewriting an existing file adds no object; a smaller one still fits.
    assert!(!s.leaves_reserve(b"data/0", BLOCK as u64 * 8));
}

#[test]
fn fill_counts_a_prefix_against_what_is_free() {
    let mut s = Store::format(Mem::new(64)).unwrap();
    assert_eq!(s.fill(b"audit/"), 0, "nothing under it yet");
    s.write(b"data/big", &[1u8; BLOCK * 30]).unwrap();
    s.append(b"audit/log/1", b"record").unwrap();
    let low = s.fill(b"audit/");
    // Other namespaces' blocks count as neither used nor free.
    while s.append(b"audit/log/1", &[2u8; 200]).is_ok() {}
    let full = s.fill(b"audit/");
    assert!(low < 10 && full >= 95, "fill {low} then {full}");
    assert!(s.fill(b"data/") >= 95, "little is free for data/ either");
}

#[test]
fn the_trail_is_100_percent_full_when_an_append_no_longer_fits() {
    for blocks in [16u64, 64, 1024] {
        let mut s = Store::format(Mem::new(blocks)).unwrap();
        s.append(b"audit/log/1", b"boot").unwrap();
        while s.append(b"audit/log/1", &[3u8; 150]).is_ok() {
            assert!(s.fill(b"audit/") <= 100);
        }
        assert_eq!(s.fill(b"audit/"), 100, "{blocks} blocks");
    }
}

/// Records `from` on, the first `take` of them, through `records_from`.
fn read_from(
    s: &mut Store<Mem>,
    path: &[u8],
    from: u64,
    take: usize,
) -> Result<Vec<Vec<u8>>, Error> {
    let mut out = Vec::new();
    s.records_from(path, from, |r| {
        if out.len() == take {
            return false;
        }
        out.push(r.to_vec());
        true
    })?;
    Ok(out)
}

/// A stream of `n` records of 1 to 999 bytes, so blocks hold a varying
/// number and some end with unused space.
fn varied(s: &mut Store<Mem>, path: &[u8], n: u32) -> Vec<Vec<u8>> {
    let all: Vec<Vec<u8>> = (0..n)
        .map(|i| bytes(1 + (i as usize * 337) % 999, i as u8))
        .collect();
    for r in &all {
        s.append(path, r).unwrap();
    }
    all
}

#[test]
fn a_read_from_any_record_gives_what_a_whole_read_does() {
    // #355: about 50 blocks, so three checkpoints and part of a fourth.
    let mut mem = Mem::new(400);
    mem.logging = false;
    let mut s = Store::format(mem).unwrap();
    let all = varied(&mut s, b"log", 400);
    let blocks = s.object(b"log").unwrap().blocks().count();
    assert!(blocks > 3 * CHECKPOINT_BLOCKS, "{blocks} blocks");
    // The index the appends kept is the one a checked scan builds.
    let kept = s.indexes[&b"log"[..]].clone();
    let mut s = Store::mount(s.into_device()).unwrap();
    assert!(s.indexes.is_empty(), "nothing is trusted from the device");
    // The first read builds it, though it stops after one record.
    assert_eq!(read_from(&mut s, b"log", 5, 1).unwrap(), [all[5].clone()]);
    assert_eq!(s.indexes[&b"log"[..]].points, kept.points);
    assert_eq!(kept.points.len(), blocks.div_ceil(CHECKPOINT_BLOCKS));
    for from in 0..=all.len() as u64 + 1 {
        for take in [0, 1, 7, usize::MAX] {
            let want: Vec<Vec<u8>> = all.iter().skip(from as usize).take(take).cloned().collect();
            assert_eq!(
                read_from(&mut s, b"log", from, take).unwrap(),
                want,
                "from {from}, {take}"
            );
        }
    }
    // Appends after a remount extend the rebuilt index.
    for i in 0..100u32 {
        let r = bytes(1 + (i as usize * 211) % 999, i as u8);
        let (n, _) = s.append(b"log", &r).unwrap();
        assert_eq!(read_from(&mut s, b"log", n, 9).unwrap(), [r]);
    }
    let points = s.indexes[&b"log"[..]].points.clone();
    let mut s = Store::mount(s.into_device()).unwrap();
    s.records(b"log", |_| {}).unwrap();
    assert_eq!(s.indexes[&b"log"[..]].points, points);
    // A deleted stream's index goes with it; a new one starts its own.
    s.delete(b"log").unwrap();
    assert!(s.indexes.is_empty());
    s.append(b"log", b"again").unwrap();
    assert_eq!(
        read_from(&mut s, b"log", 0, 9).unwrap(),
        [b"again".to_vec()]
    );
    assert_eq!(
        s.records_from(b"nothing", 0, |_| true),
        Err(Error::NotFound)
    );
}

#[test]
fn a_read_from_a_record_checks_what_it_reads() {
    let mut mem = Mem::new(400);
    mem.logging = false;
    let mut s = Store::format(mem).unwrap();
    let all = varied(&mut s, b"log", 400);
    let blocks: Vec<u64> = s.object(b"log").unwrap().blocks().collect();
    // Record numbers at the start of logical blocks.
    let first =
        |s: &Store<Mem>, i: usize| s.indexes[&b"log"[..]].points[i / CHECKPOINT_BLOCKS].first;
    let from_2 = first(&s, 2 * CHECKPOINT_BLOCKS);
    // A payload byte in block 18, between the second checkpoint and the
    // third: its record's CRC fails.
    let at = blocks[CHECKPOINT_BLOCKS + 2] as usize * BLOCK + RECORD_HEADER + 1;
    s.dev.data[at] ^= 1;
    assert_eq!(
        read_from(&mut s, b"log", from_2 - 1, 1),
        Err(Error::Corrupt)
    );
    assert_eq!(
        read_from(&mut s, b"log", 0, usize::MAX),
        Err(Error::Corrupt)
    );
    // A read from the third checkpoint on does not read that block: it
    // neither needs nor checks it.
    let want: Vec<Vec<u8>> = all[from_2 as usize..].to_vec();
    assert_eq!(read_from(&mut s, b"log", from_2, usize::MAX).unwrap(), want);
    s.dev.data[at] ^= 1;
    // A changed chain value in the tail block fails the end checks.
    let tail = *blocks.last().unwrap() as usize * BLOCK;
    s.dev.data[tail + 8] ^= 1;
    assert_eq!(read_from(&mut s, b"log", 399, 1), Err(Error::Corrupt));
}

/// One `evidence` tick's reads, as `bin/evidence` makes them (#355): the
/// latest head, the records after what the collector holds (at most 60
/// KiB), and a window of heads around them. `whole` reads each stream from
/// its start, as `records` did before. The blocks read.
fn tick_reads(s: &mut Store<Mem>, held: u64, whole: bool) -> u64 {
    let before = s.dev.reads;
    let heads = s.stat(b"audit/head/1").unwrap().records;
    let read = |s: &mut Store<Mem>, path: &[u8], from: u64, room: usize| {
        let mut used = 0;
        if whole {
            let mut i = 0;
            s.records(path, |r| {
                if i >= from && used + 4 + r.len() <= room {
                    used += 4 + r.len();
                }
                i += 1;
            })
            .unwrap();
        } else {
            s.records_from(path, from, |r| {
                used += 4 + r.len();
                used <= room
            })
            .unwrap();
        }
    };
    read(s, b"audit/head/1", heads - 1, 4096);
    read(s, b"audit/log/1", held, 60 * 1024);
    read(s, b"audit/head/1", held.saturating_sub(20), 4096);
    s.dev.reads - before
}

#[test]
fn an_evidence_tick_reads_the_same_however_long_the_trail() {
    // #355: a trail of `n` records, each with its 160-byte signed head,
    // and the collector 20 behind. Before, each tick read both streams
    // whole; now, what it sends and at most a checkpoint's blocks more.
    let mut costs = Vec::new();
    for n in [500u64, 2000, 8000] {
        let mut mem = Mem::new(2048);
        mem.logging = false;
        let mut s = Store::format(mem).unwrap();
        for i in 0..n {
            s.append(b"audit/log/1", &bytes(100, i as u8)).unwrap();
            s.append(b"audit/head/1", &bytes(160, i as u8)).unwrap();
        }
        let mut s = Store::mount(s.into_device()).unwrap();
        let first = tick_reads(&mut s, n - 20, false);
        let now = tick_reads(&mut s, n - 20, false);
        let before = tick_reads(&mut s, n - 20, true);
        std::println!(
            "{n} records: {before} blocks a tick before, {now} now ({first} the first after mount)"
        );
        costs.push((before, now));
    }
    let bound = 3 * (CHECKPOINT_BLOCKS as u64 + 1);
    assert!(costs.iter().all(|&(_, now)| now <= bound), "{costs:?}");
    assert!(costs.windows(2).all(|w| w[1].0 > 3 * w[0].0), "{costs:?}");
    assert!(costs[2].0 > 20 * costs[2].1, "{costs:?}");
}

#[test]
fn a_channel_segment_takes_records_of_1_to_4032_bytes_and_goes_whole() {
    // #380: the records `APPEND_BUFFER` appends, at both ends, durable at
    // every write.
    check_crashes("append a 1-byte record", |s| {
        s.append(b"agents/ch/a/b/0", &[7]).map(|_| ())
    });
    check_crashes("append a 4,032-byte record", |s| {
        s.append(b"agents/ch/a/b/0", &bytes(MAX_RECORD, 6))
            .map(|_| ())
    });
    assert_eq!(MAX_RECORD, 4032);
    let mut s = Store::format(Mem::new(200)).unwrap();
    let free = s.free_blocks();
    // A whole segment: 64 records, alternately the smallest and largest.
    let all: Vec<Vec<u8>> = (0..64u8)
        .map(|i| bytes(if i % 2 == 0 { 1 } else { MAX_RECORD }, i))
        .collect();
    for (n, r) in all.iter().enumerate() {
        assert_eq!(s.append(b"agents/ch/a/b/0", r).unwrap().0, n as u64);
    }
    s.write(b"agents/ch/a/b/ack", &[1; 13]).unwrap();
    let mut s = Store::mount(s.into_device()).unwrap();
    assert_eq!(read_from(&mut s, b"agents/ch/a/b/0", 0, 64).unwrap(), all);
    assert_eq!(
        read_from(&mut s, b"agents/ch/a/b/0", 63, 64).unwrap(),
        [all[63].clone()]
    );
    // Deleted once acknowledged: its blocks come back, and a segment of
    // the same name would number from 0 again.
    let full = s.free_blocks();
    assert!(free - full >= 32, "{free} free, then {full}");
    s.delete(b"agents/ch/a/b/0").unwrap();
    s.delete(b"agents/ch/a/b/ack").unwrap();
    let mut s = Store::mount(s.into_device()).unwrap();
    // Within the index blocks the newest generations keep.
    assert!(free - s.free_blocks() <= 2, "{} free", s.free_blocks());
    assert_eq!(s.stat(b"agents/ch/a/b/0").err(), Some(Error::NotFound));
    assert_eq!(s.append(b"agents/ch/a/b/0", &[1]).unwrap().0, 0);
}
