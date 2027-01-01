//! Extract and cache openWakeWord embeddings for fast training/evaluation.

use std::collections::hash_map::DefaultHasher;
use std::fs::{self, File};
use std::hash::{Hash, Hasher};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use atlas_voice::{AudioBuffer, OwwBackbone, VoiceModelPaths, EMB_DIM};

const MAGIC: &[u8; 8] = b"OWWCACHE";

fn read_u32(reader: &mut impl Read) -> std::io::Result<u32> {
    let mut bytes = [0_u8; 4];
    reader.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_f32(reader: &mut impl Read) -> std::io::Result<f32> {
    let mut bytes = [0_u8; 4];
    reader.read_exact(&mut bytes)?;
    Ok(f32::from_le_bytes(bytes))
}

struct CachedClip {
    label: bool,
    is_val: bool,
    duration: f64,
    embeddings: Vec<Vec<f32>>,
}

fn read_cache(path: &Path) -> std::io::Result<Vec<CachedClip>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut magic = [0_u8; 8];
    reader.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "bad cache magic",
        ));
    }
    let count = read_u32(&mut reader)? as usize;
    let mut clips = Vec::with_capacity(count);
    for _ in 0..count {
        let mut meta = [0_u8; 8];
        reader.read_exact(&mut meta)?;
        let label = meta[0] != 0;
        let is_val = meta[1] != 0;
        let duration = f32::from_le_bytes([meta[4], meta[5], meta[6], meta[7]]) as f64;
        let n_emb = read_u32(&mut reader)? as usize;
        let mut embeddings = Vec::with_capacity(n_emb);
        for _ in 0..n_emb {
            let mut vector = Vec::with_capacity(EMB_DIM);
            for _ in 0..EMB_DIM {
                vector.push(read_f32(&mut reader)?);
            }
            embeddings.push(vector);
        }
        clips.push(CachedClip {
            label,
            is_val,
            duration,
            embeddings,
        });
    }
    Ok(clips)
}

fn write_cache(path: &Path, clips: &[CachedClip]) -> std::io::Result<()> {
    let file = File::create(path)?;
    let mut writer = BufWriter::new(file);
    writer.write_all(MAGIC)?;
    writer.write_all(&(clips.len() as u32).to_le_bytes())?;
    for clip in clips {
        writer.write_all(&[u8::from(clip.label), u8::from(clip.is_val), 0, 0])?;
        writer.write_all(&(clip.duration as f32).to_le_bytes())?;
        writer.write_all(&(clip.embeddings.len() as u32).to_le_bytes())?;
        for vector in &clip.embeddings {
            for value in vector {
                writer.write_all(&value.to_le_bytes())?;
            }
        }
    }
    writer.flush()
}

fn collect(dir: &Path, prefix: &str, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.path());
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, prefix, out)?;
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("wav") {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if name.starts_with(prefix) {
                out.push(path);
            }
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut out: Option<PathBuf> = None;
    let mut merge: Vec<PathBuf> = Vec::new();
    let mut specs: Vec<(PathBuf, String)> = Vec::new();
    let mut label = false;
    let mut cap: Option<f32> = None;
    let mut val_mod = 0_usize;
    let mut shard = (0_usize, 1_usize);
    let mut is_merge = false;
    let mut index = 0_usize;
    while index < raw.len() {
        let key = &raw[index];
        index += 1;
        let value = raw
            .get(index)
            .cloned()
            .ok_or_else(|| format!("missing value for {key}"))?;
        match key.as_str() {
            "--out" => {
                out = Some(PathBuf::from(value));
                index += 1;
            }
            "--merge" => {
                is_merge = true;
                merge.push(PathBuf::from(value));
                index += 1;
            }
            "--label" => {
                label = value == "pos";
                index += 1;
            }
            "--cap" => {
                cap = Some(value.parse()?);
                index += 1;
            }
            "--val-mod" => {
                val_mod = value.parse()?;
                index += 1;
            }
            "--shard" => {
                let (a, b) = value
                    .split_once('/')
                    .ok_or_else(|| "shard must be I/N".to_owned())?;
                shard = (a.parse()?, b.parse()?);
                index += 1;
            }
            "--spec" => {
                let (dir, prefix) = value
                    .split_once(':')
                    .ok_or_else(|| "spec must be DIR:PREFIX".to_owned())?;
                specs.push((PathBuf::from(dir), prefix.to_owned()));
                index += 1;
            }
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    let out = out.ok_or("need --out")?;
    if is_merge {
        let mut merged = Vec::new();
        for path in &merge {
            merged.extend(read_cache(path)?);
        }
        write_cache(&out, &merged)?;
        println!(
            "OWW_CACHE_MERGED {} clips -> {}",
            merged.len(),
            out.display()
        );
        return Ok(());
    }
    let mut paths = Vec::new();
    for (dir, prefix) in &specs {
        collect(dir, prefix, &mut paths)?;
    }
    paths.sort();
    paths.dedup();
    if shard.1 > 1 {
        paths = paths
            .into_iter()
            .enumerate()
            .filter(|(i, _)| i % shard.1 == shard.0)
            .map(|(_, path)| path)
            .collect();
    }
    let models = VoiceModelPaths::resolve();
    let mut backbone = OwwBackbone::from_models(&models)?;
    let mut clips = Vec::with_capacity(paths.len());
    for (path_index, path) in paths.iter().enumerate() {
        let mut audio = AudioBuffer::read_wav_file(path)?;
        if let Some(limit_seconds) = cap {
            let limit = (limit_seconds * 16_000.0) as usize;
            if audio.samples.len() > limit {
                audio.samples.truncate(limit);
            }
        }
        let duration = audio.samples.len() as f64 / 16_000.0;
        let embeddings = backbone.clip_embeddings(&audio)?;
        if embeddings.is_empty() {
            continue;
        }
        let mut hasher = DefaultHasher::new();
        path.hash(&mut hasher);
        let is_val = val_mod > 0 && hasher.finish() as usize % val_mod == 0;
        clips.push(CachedClip {
            label,
            is_val,
            duration,
            embeddings,
        });
        if (path_index + 1) % 100 == 0 {
            eprintln!(
                "cache {}: {}/{}",
                out.display(),
                path_index + 1,
                paths.len()
            );
        }
    }
    write_cache(&out, &clips)?;
    println!("OWW_CACHE_SAVED {} clips -> {}", clips.len(), out.display());
    Ok(())
}
