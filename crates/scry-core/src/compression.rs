//! Layer compression helpers: gzip and zstd (including `zstd:chunked`).
//!
//! Gzip uses `flate2`'s pure-Rust backend. Zstd uses the `zstd` crate.
//!
//! `zstd:chunked` in `containers/image` is an extension that embeds per-file
//! chunk metadata (TOC) in the zstd frame plus manifest annotations. Producing
//! that requires a tar-aware chunker; this module deliberately documents that
//! [`CompressionAlgorithm::ZstdChunked`] currently falls back to a valid
//! regular zstd stream with the same OCI media type
//! (`application/vnd.oci.image.layer.v1.tar+zstd`) and no chunk annotations.
//! Callers that need true `zstd:chunked` random access must handle it as a
//! future enhancement; reading such layers works because they are still plain
//! zstd streams.

use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;

use crate::error::{Error, Result};

/// Compression algorithms supported for OCI/Docker layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompressionAlgorithm {
    Gzip,
    Zstd,
    /// Regular zstd compression (see module docs: no chunk metadata is
    /// emitted yet, but the stream is valid and readable as zstd).
    ZstdChunked,
}

impl CompressionAlgorithm {
    /// Algorithm name as accepted by skopeo's `--dest-compress-format`.
    pub const fn name(self) -> &'static str {
        match self {
            CompressionAlgorithm::Gzip => "gzip",
            CompressionAlgorithm::Zstd => "zstd",
            CompressionAlgorithm::ZstdChunked => "zstd:chunked",
        }
    }

    /// Parse an algorithm name (`gzip`, `zstd`, `zstd:chunked`).
    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "gzip" => Ok(CompressionAlgorithm::Gzip),
            "zstd" => Ok(CompressionAlgorithm::Zstd),
            "zstd:chunked" => Ok(CompressionAlgorithm::ZstdChunked),
            other => Err(Error::Compression(format!(
                "unsupported compression format {other:?} (supported: gzip, zstd, zstd:chunked)"
            ))),
        }
    }

    /// OCI layer media type for a layer compressed with this algorithm.
    pub const fn oci_layer_media_type(self) -> &'static str {
        match self {
            CompressionAlgorithm::Gzip => "application/vnd.oci.image.layer.v1.tar+gzip",
            CompressionAlgorithm::Zstd | CompressionAlgorithm::ZstdChunked => {
                "application/vnd.oci.image.layer.v1.tar+zstd"
            }
        }
    }

    /// Whether this algorithm needs a manifest format that supports it
    /// (Docker schema 2 only commonly supports gzip).
    pub const fn is_gzip(self) -> bool {
        matches!(self, CompressionAlgorithm::Gzip)
    }
}

/// Gzip magic bytes (`1f 8b 08`).
pub const GZIP_MAGIC: [u8; 3] = [0x1f, 0x8b, 0x08];
/// Zstd frame magic bytes (`28 b5 2f fd`, little-endian `0xFD2FB528`).
pub const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// Detect the compression algorithm of a byte stream from its magic bytes.
///
/// Returns `None` for uncompressed data. `zstd:chunked` frames are detected as
/// plain [`CompressionAlgorithm::Zstd`] because the chunk metadata lives inside
/// manifest annotations and zstd frames.
pub fn detect_compression(data: &[u8]) -> Option<CompressionAlgorithm> {
    if data.starts_with(&GZIP_MAGIC) {
        Some(CompressionAlgorithm::Gzip)
    } else if data.starts_with(&ZSTD_MAGIC) {
        Some(CompressionAlgorithm::Zstd)
    } else {
        None
    }
}

/// Returns true if `data` starts with a gzip or zstd magic header.
pub fn is_compressed(data: &[u8]) -> bool {
    detect_compression(data).is_some()
}

/// Compress `data` with the chosen algorithm and optional level.
///
/// Default levels are gzip 6 and zstd 3. For gzip, levels outside `0..=9` are
/// rejected; zstd levels are passed to libzstd (which validates them).
pub fn compress(
    data: &[u8],
    algorithm: CompressionAlgorithm,
    level: Option<i32>,
) -> Result<Vec<u8>> {
    match algorithm {
        CompressionAlgorithm::Gzip => compress_gzip(data, level),
        CompressionAlgorithm::Zstd | CompressionAlgorithm::ZstdChunked => {
            compress_zstd(data, level)
        }
    }
}

/// Compress `data` as a gzip stream.
pub fn compress_gzip(data: &[u8], level: Option<i32>) -> Result<Vec<u8>> {
    let level = level.unwrap_or(6);
    if !(0..=9).contains(&level) {
        return Err(Error::Compression(format!(
            "invalid gzip compression level {level}: expected 0..=9"
        )));
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::new(level as u32));
    encoder
        .write_all(data)
        .map_err(|e| Error::Compression(format!("gzip compression failed: {e}")))?;
    encoder
        .finish()
        .map_err(|e| Error::Compression(format!("gzip compression failed: {e}")))
}

/// Compress `data` as a zstd stream.
pub fn compress_zstd(data: &[u8], level: Option<i32>) -> Result<Vec<u8>> {
    let level = level.unwrap_or(3);
    zstd::bulk::compress(data, level)
        .map_err(|e| Error::Compression(format!("zstd compression failed: {e}")))
}

/// Compress `data` as zstd using the `zstd:chunked` enum variant.
///
/// Currently identical to [`compress_zstd`]; see the module docs.
pub fn compress_zstd_chunked(data: &[u8], level: Option<i32>) -> Result<Vec<u8>> {
    compress_zstd(data, level)
}

/// Decompress `data` with the chosen algorithm.
pub fn decompress(data: &[u8], algorithm: CompressionAlgorithm) -> Result<Vec<u8>> {
    match algorithm {
        CompressionAlgorithm::Gzip => decompress_gzip(data),
        CompressionAlgorithm::Zstd | CompressionAlgorithm::ZstdChunked => decompress_zstd(data),
    }
}

/// Decompress a gzip stream (including concatenated members).
pub fn decompress_gzip(data: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = MultiGzDecoder::new(data);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| Error::Compression(format!("gzip decompression failed: {e}")))?;
    Ok(out)
}

/// Decompress a zstd stream.
pub fn decompress_zstd(data: &[u8]) -> Result<Vec<u8>> {
    zstd::stream::decode_all(data)
        .map_err(|e| Error::Compression(format!("zstd decompression failed: {e}")))
}

/// Detect compression and decompress if compressed.
///
/// Returns the uncompressed bytes and the algorithm that was detected (or
/// `None` if the input was already uncompressed).
pub fn auto_decompress(data: &[u8]) -> Result<(Vec<u8>, Option<CompressionAlgorithm>)> {
    match detect_compression(data) {
        Some(algorithm) => {
            let out = decompress(data, algorithm)?;
            Ok((out, Some(algorithm)))
        }
        None => Ok((data.to_vec(), None)),
    }
}

/// Detect compression and decompress if compressed, returning only bytes.
pub fn decompress_auto(data: &[u8]) -> Result<Vec<u8>> {
    let (out, _) = auto_decompress(data)?;
    Ok(out)
}

/// OCI layer media type for an optional compression algorithm.
///
/// `None` means an uncompressed tar layer.
pub fn oci_layer_media_type(algorithm: Option<CompressionAlgorithm>) -> &'static str {
    match algorithm {
        None => "application/vnd.oci.image.layer.v1.tar",
        Some(a) => a.oci_layer_media_type(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn magic_detection() {
        let gz = compress_gzip(b"hello world", None).unwrap();
        let zs = compress_zstd(b"hello world", None).unwrap();
        assert_eq!(detect_compression(&gz), Some(CompressionAlgorithm::Gzip));
        assert_eq!(detect_compression(&zs), Some(CompressionAlgorithm::Zstd));
        assert_eq!(detect_compression(b"plain bytes"), None);
        assert!(is_compressed(&gz));
        assert!(is_compressed(&zs));
        assert!(!is_compressed(b"plain bytes"));
        assert_eq!(&gz[..3], &GZIP_MAGIC);
        assert_eq!(&zs[..4], &ZSTD_MAGIC);
    }

    #[test]
    fn gzip_roundtrip_and_levels() {
        let input = b"hello gzip layer data".repeat(100);
        for level in [None, Some(0), Some(1), Some(9)] {
            let compressed = compress_gzip(&input, level).unwrap();
            if level != Some(0) {
                assert!(compressed.len() < input.len());
            }
            let out = decompress_gzip(&compressed).unwrap();
            assert_eq!(out, input);
        }
        assert!(compress_gzip(b"x", Some(10)).is_err());
        assert!(compress_gzip(b"x", Some(-1)).is_err());
    }

    #[test]
    fn zstd_roundtrip() {
        let input = b"hello zstd layer data".repeat(100);
        for algo in [
            CompressionAlgorithm::Zstd,
            CompressionAlgorithm::ZstdChunked,
        ] {
            let compressed = compress(&input, algo, None).unwrap();
            assert_eq!(
                detect_compression(&compressed),
                Some(CompressionAlgorithm::Zstd)
            );
            let out = decompress(&compressed, algo).unwrap();
            assert_eq!(out, input);
        }
        let compressed = compress_zstd(&input, Some(1)).unwrap();
        assert_eq!(decompress_zstd(&compressed).unwrap(), input);
    }

    #[test]
    fn auto_decompress_roundtrip() {
        let input = b"some tar bytes".repeat(10);
        let (out, algo) = auto_decompress(&input).unwrap();
        assert_eq!(out, input);
        assert_eq!(algo, None);

        for algo in [CompressionAlgorithm::Gzip, CompressionAlgorithm::Zstd] {
            let compressed = compress(&input, algo, None).unwrap();
            let (out, detected) = auto_decompress(&compressed).unwrap();
            assert_eq!(out, input);
            assert_eq!(detected, Some(algo));
            assert_eq!(decompress_auto(&compressed).unwrap(), input);
        }
    }

    #[test]
    fn empty_roundtrips() {
        for algo in [
            CompressionAlgorithm::Gzip,
            CompressionAlgorithm::Zstd,
            CompressionAlgorithm::ZstdChunked,
        ] {
            let compressed = compress(b"", algo, None).unwrap();
            assert_eq!(decompress(&compressed, algo).unwrap(), b"");
        }
    }

    #[test]
    fn media_types() {
        assert_eq!(
            oci_layer_media_type(None),
            "application/vnd.oci.image.layer.v1.tar"
        );
        assert_eq!(
            oci_layer_media_type(Some(CompressionAlgorithm::Gzip)),
            "application/vnd.oci.image.layer.v1.tar+gzip"
        );
        assert_eq!(
            oci_layer_media_type(Some(CompressionAlgorithm::ZstdChunked)),
            "application/vnd.oci.image.layer.v1.tar+zstd"
        );
        assert_eq!(
            CompressionAlgorithm::parse("zstd:chunked").unwrap(),
            CompressionAlgorithm::ZstdChunked
        );
        assert!(CompressionAlgorithm::parse("lz4").is_err());
    }

    #[test]
    fn invalid_compressed_stream_errors() {
        assert!(decompress_gzip(b"not gzip").is_err());
        assert!(decompress_zstd(b"not zstd").is_err());
    }
}
