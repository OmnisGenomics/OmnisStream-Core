use crate::error::ApiError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteRange {
    pub start: u64,
    pub len: u64,
}

impl ByteRange {
    pub fn end_inclusive(self) -> u64 {
        self.start.saturating_add(self.len.saturating_sub(1))
    }
}

pub fn parse_range_header(
    value: &str,
    total_len: u64,
    max_len: u64,
) -> Result<ByteRange, ApiError> {
    let value = value.trim();
    let Some(ranges) = value.strip_prefix("bytes=") else {
        return Err(ApiError::InvalidArgument(format!(
            "unsupported Range header (expected bytes=...): {value:?}"
        )));
    };

    if ranges.contains(',') {
        return Err(ApiError::InvalidArgument(
            "multiple ranges are not supported".to_string(),
        ));
    }

    if total_len == 0 {
        return Err(ApiError::RangeNotSatisfiable(
            "resource is empty".to_string(),
        ));
    }

    let (start, end_inclusive) = if let Some(suffix) = ranges.strip_prefix('-') {
        let suffix_len = parse_u64("suffix length", suffix)?;
        if suffix_len == 0 {
            return Err(ApiError::InvalidArgument(
                "suffix length must be > 0".to_string(),
            ));
        }
        let suffix_len = suffix_len.min(total_len);
        let start = total_len.saturating_sub(suffix_len);
        (start, total_len - 1)
    } else if let Some((a, b)) = ranges.split_once('-') {
        let start = parse_u64("range start", a)?;
        let end_inclusive = if b.trim().is_empty() {
            total_len - 1
        } else {
            parse_u64("range end", b)?
        };
        if start > end_inclusive {
            return Err(ApiError::RangeNotSatisfiable(format!(
                "start {start} > end {end_inclusive}"
            )));
        }
        (start, end_inclusive)
    } else {
        return Err(ApiError::InvalidArgument(format!(
            "malformed Range header: {value:?}"
        )));
    };

    if start >= total_len {
        return Err(ApiError::RangeNotSatisfiable(format!(
            "range start {start} >= length {total_len}"
        )));
    }

    let end_inclusive = end_inclusive.min(total_len.saturating_sub(1));
    let len = end_inclusive.saturating_sub(start).saturating_add(1);

    if len > max_len {
        return Err(ApiError::RangeNotSatisfiable(format!(
            "range length {len} exceeds max_range_bytes {max_len}"
        )));
    }

    Ok(ByteRange { start, len })
}

fn parse_u64(label: &str, s: &str) -> Result<u64, ApiError> {
    let s = s.trim();
    s.parse::<u64>()
        .map_err(|_| ApiError::InvalidArgument(format!("invalid {label}: {s:?} (expected u64)")))
}
