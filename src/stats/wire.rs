use super::aggregate::InternalCallRecord;
use super::sqlite::GenerationEvent;
use super::*;

#[derive(Debug, Clone, Copy)]
pub(super) enum WireValue<'a> {
    Varint(u64),
    Fixed,
    Bytes(&'a [u8]),
}

#[derive(Debug, Clone, Copy)]
pub(super) struct WireError;

pub(super) fn decode_varint(bytes: &[u8], offset: usize) -> Result<(u64, usize), WireError> {
    if offset >= bytes.len() {
        return Err(WireError);
    }
    let mut value = 0_u64;
    for byte_index in 0..10 {
        let pos = offset.checked_add(byte_index).ok_or(WireError)?;
        let byte = *bytes.get(pos).ok_or(WireError)?;
        let payload = u64::from(byte & 0x7f);
        if byte_index == 9 && payload > 1 {
            return Err(WireError);
        }
        value |= payload << (byte_index * 7);
        if byte & 0x80 == 0 {
            return Ok((value, pos + 1));
        }
    }
    Err(WireError)
}

pub(super) fn visit_wire_fields<'a, F>(bytes: &'a [u8], mut on_field: F) -> Result<(), WireError>
where
    F: FnMut(u32, WireValue<'a>) -> Result<(), WireError>,
{
    let mut offset = 0;
    while offset < bytes.len() {
        let (tag, tag_end) = decode_varint(bytes, offset)?;
        let raw_number = tag >> 3;
        if raw_number == 0 {
            return Err(WireError);
        }
        let number = u32::try_from(raw_number).map_err(|_| WireError)?;
        match tag & 0x7 {
            0 => {
                let (value, value_end) = decode_varint(bytes, tag_end)?;
                on_field(number, WireValue::Varint(value))?;
                offset = value_end;
            }
            1 | 5 => {
                let width = if tag & 0x7 == 1 { 8 } else { 4 };
                let end = tag_end.checked_add(width).ok_or(WireError)?;
                if end > bytes.len() {
                    return Err(WireError);
                }
                on_field(number, WireValue::Fixed)?;
                offset = end;
            }
            2 => {
                let (length, length_end) = decode_varint(bytes, tag_end)?;
                let length = usize::try_from(length).map_err(|_| WireError)?;
                let end = length_end.checked_add(length).ok_or(WireError)?;
                if end > bytes.len() {
                    return Err(WireError);
                }
                on_field(number, WireValue::Bytes(&bytes[length_end..end]))?;
                offset = end;
            }
            _ => return Err(WireError),
        }
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct ParsedDuration {
    pub(super) present: bool,
    pub(super) seconds: u64,
    pub(super) nanos: u64,
}

impl ParsedDuration {
    pub(super) fn parse_into(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        self.present = true;
        visit_wire_fields(bytes, |num, val| match (num, val) {
            (1, WireValue::Varint(v)) => {
                self.seconds = v;
                Ok(())
            }
            (2, WireValue::Varint(v)) => {
                self.nanos = v;
                Ok(())
            }
            (1 | 2, _) => Err(WireError),
            _ => Ok(()),
        })
    }

    pub(super) fn as_positive_seconds(&self) -> Option<f64> {
        if !self.present || self.seconds > i64::MAX as u64 || self.nanos >= 1_000_000_000 {
            return None;
        }
        let value = self.seconds as f64 + self.nanos as f64 / 1_000_000_000.0;
        (value > 0.0 && value.is_finite()).then_some(value)
    }
}

#[derive(Default)]
pub(super) struct ParsedWrapped<'a> {
    pub(super) present: bool,
    pub(super) has_usage: bool,
    pub(super) sys_in: u64,
    pub(super) raw_in: u64,
    pub(super) out_tok: u64,
    pub(super) cached_tok: u64,
    pub(super) embedded_ts: Option<u64>,
    pub(super) ttft: ParsedDuration,
    pub(super) streaming: ParsedDuration,
    pub(super) retries: Option<u64>,
    pub(super) model_id: Option<&'a str>,
    pub(super) label: Option<&'a str>,
}

pub(super) fn parse_timestamp_into(bytes: &[u8], out: &mut Option<u64>) -> Result<(), WireError> {
    visit_wire_fields(bytes, |num, val| match (num, val) {
        (1, WireValue::Varint(v)) => {
            *out = Some(v);
            Ok(())
        }
        (1, _) => Err(WireError),
        _ => Ok(()),
    })
}

pub(super) fn parse_wrapped_into<'a>(
    bytes: &'a [u8],
    out: &mut ParsedWrapped<'a>,
) -> Result<(), WireError> {
    out.present = true;
    visit_wire_fields(bytes, |num, val| match (num, val) {
        (4, WireValue::Bytes(slice)) => {
            out.has_usage = true;
            visit_wire_fields(slice, |u_num, u_val| match (u_num, u_val) {
                (1, WireValue::Varint(v)) => {
                    out.sys_in = v;
                    Ok(())
                }
                (2, WireValue::Varint(v)) => {
                    out.raw_in = v;
                    Ok(())
                }
                (3, WireValue::Varint(v)) => {
                    out.out_tok = v;
                    Ok(())
                }
                (5, WireValue::Varint(v)) => {
                    out.cached_tok = v;
                    Ok(())
                }
                (1 | 2 | 3 | 5, _) => Err(WireError),
                _ => Ok(()),
            })
        }
        (9, WireValue::Bytes(timing)) => {
            visit_wire_fields(timing, |t_num, t_val| match (t_num, t_val) {
                (4, WireValue::Bytes(ts_msg)) => parse_timestamp_into(ts_msg, &mut out.embedded_ts),
                (4, _) => Err(WireError),
                _ => Ok(()),
            })
        }
        (11, WireValue::Bytes(slice)) => out.ttft.parse_into(slice),
        (12, WireValue::Bytes(slice)) => out.streaming.parse_into(slice),
        (14, WireValue::Varint(v)) => {
            out.retries = Some(v);
            Ok(())
        }
        (19, WireValue::Bytes(raw)) => {
            out.model_id = Some(std::str::from_utf8(raw).map_err(|_| WireError)?);
            Ok(())
        }
        (21, WireValue::Bytes(raw)) => {
            out.label = Some(std::str::from_utf8(raw).map_err(|_| WireError)?);
            Ok(())
        }
        (4 | 9 | 11 | 12 | 14 | 19 | 21, _) => Err(WireError),
        _ => Ok(()),
    })
}

pub(super) struct ParsedOuterBlob<'a> {
    pub(super) has_error: bool,
    pub(super) wrapped_valid: bool,
    pub(super) wrapped: ParsedWrapped<'a>,
}

pub(super) fn parse_outer_blob(blob: &[u8]) -> Result<ParsedOuterBlob<'_>, WireError> {
    let mut out = ParsedOuterBlob {
        has_error: false,
        wrapped_valid: true,
        wrapped: ParsedWrapped::default(),
    };
    visit_wire_fields(blob, |num, val| match (num, val) {
        (1, WireValue::Bytes(slice)) => {
            if out.wrapped_valid && parse_wrapped_into(slice, &mut out.wrapped).is_err() {
                out.wrapped_valid = false;
            }
            Ok(())
        }
        (1, _) => {
            out.wrapped_valid = false;
            Ok(())
        }
        (5, WireValue::Bytes(raw)) => {
            let s = std::str::from_utf8(raw).map_err(|_| WireError)?;
            out.has_error = !s.trim().is_empty();
            Ok(())
        }
        (5, _) => Err(WireError),
        _ => Ok(()),
    })?;
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ModelNameClass {
    Absent,
    Valid(String),
    RejectedUntrusted,
}

/// Filter out control characters, non-ASCII text, paths, emails, URLs, and credential prefixes
/// without maintaining a hardcoded public model-family dictionary (`M-8`).
pub(super) fn is_safe_model_name(cleaned: &str) -> bool {
    if cleaned.is_empty()
        || cleaned.len() > MAX_MODEL_NAME_BYTES
        || !cleaned.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return false;
    }
    let lower = cleaned.to_ascii_lowercase();
    !cleaned.contains(['/', '\\', '@'])
        && !cleaned.contains("ya29.")
        && !cleaned.contains("GOCSPX-")
        && !lower.contains("go-keyring-base64:")
        && !lower.starts_with("file:")
        && !lower.starts_with("unix:")
}

pub(super) fn classify_model_name(raw: &str) -> ModelNameClass {
    if raw.trim().is_empty() {
        return ModelNameClass::Absent;
    }
    if raw.len() > MAX_MODEL_NAME_BYTES * 2 {
        return ModelNameClass::RejectedUntrusted;
    }
    let cleaned = terminal_text(raw);
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return ModelNameClass::Absent;
    }
    if !is_safe_model_name(&collapsed) {
        return ModelNameClass::RejectedUntrusted;
    }
    ModelNameClass::Valid(collapsed)
}

pub(super) fn step_timestamp(step_metadata: &[u8]) -> Option<i64> {
    let mut secs = None;
    visit_wire_fields(step_metadata, |num, val| match (num, val) {
        (1, WireValue::Bytes(inner)) => parse_timestamp_into(inner, &mut secs),
        (1, _) => Err(WireError),
        _ => Ok(()),
    })
    .ok()?;
    let secs = i64::try_from(secs?).ok()?;
    (secs > 0).then_some(secs)
}

#[derive(Clone, Copy, Default)]
pub(super) struct StepGenInfo {
    pub(super) timestamp: Option<i64>,
    pub(super) status: Option<i64>,
}

pub(super) fn is_tps_eligible_status(status: StatsCallStatus) -> bool {
    matches!(status, StatsCallStatus::Ok | StatsCallStatus::Cleared)
}

pub(super) fn classify_step_status_from_flag(
    step_status: Option<i64>,
    has_error: bool,
) -> StatsCallStatus {
    if has_error {
        return StatsCallStatus::Error;
    }
    match step_status {
        Some(3) => StatsCallStatus::Ok,
        Some(5) => StatsCallStatus::Cleared,
        Some(4 | 7) => StatsCallStatus::Error,
        Some(6) => StatsCallStatus::Canceled,
        Some(12) => StatsCallStatus::Interrupted,
        Some(1 | 2 | 8 | 9 | 11) => StatsCallStatus::Running,
        _ => StatsCallStatus::Unknown,
    }
}

pub(super) fn decode_wrapped_timings(
    w: &ParsedWrapped<'_>,
    step_ok: bool,
) -> (Option<f64>, Option<f64>, Option<f64>) {
    if !w.present {
        return (None, None, None);
    }
    let ttft_seconds = w.ttft.as_positive_seconds();
    let streaming_seconds = w.streaming.as_positive_seconds();
    let duration_seconds = match (ttft_seconds, streaming_seconds) {
        (Some(t), Some(s)) if (t + s).is_finite() => Some(t + s),
        (Some(t), None) => Some(t),
        _ => None,
    };
    let output_tps = if step_ok && ttft_seconds.is_some() && matches!(w.retries, None | Some(0)) {
        match (w.has_usage && w.out_tok > 0, streaming_seconds) {
            (true, Some(ss)) if ss >= MIN_PERF_STREAMING_SECONDS => {
                let tps = w.out_tok as f64 / ss;
                (tps.is_finite() && tps > 0.0).then_some(tps)
            }
            _ => None,
        }
    } else {
        None
    };
    (ttft_seconds, duration_seconds, output_tps)
}

#[derive(Debug, Clone)]
pub(super) struct PerfSample {
    pub(super) model: String,
    pub(super) timestamp_seconds: i64,
    pub(super) ttft_seconds: f64,
    pub(super) output_tps: f64,
}

pub(super) fn build_generation_event(
    w: &ParsedWrapped<'_>,
    step_ts: Option<i64>,
) -> Option<GenerationEvent> {
    if !w.present || !w.has_usage {
        return None;
    }
    let model_id_cls = w
        .model_id
        .map(classify_model_name)
        .unwrap_or(ModelNameClass::Absent);
    let label_cls = w
        .label
        .map(classify_model_name)
        .unwrap_or(ModelNameClass::Absent);
    let uncached_input_tokens = w.sys_in.checked_add(w.raw_in)?;
    let generated = w.raw_in != 0 || w.out_tok != 0 || w.cached_tok != 0;
    let has_model = !matches!(model_id_cls, ModelNameClass::Absent)
        || !matches!(label_cls, ModelNameClass::Absent);
    if !generated && (!has_model || uncached_input_tokens == 0) {
        return None;
    }
    let embedded_ts = match w.embedded_ts {
        Some(raw) => {
            let s = i64::try_from(raw).ok()?;
            (s > 0).then_some(s)
        }
        None => None,
    };
    let timestamp_seconds = embedded_ts.or(step_ts)?;
    let total_tokens = uncached_input_tokens
        .checked_add(w.cached_tok)?
        .checked_add(w.out_tok)?;
    let model = match (label_cls, model_id_cls) {
        (ModelNameClass::Valid(lbl), _) => lbl,
        (_, ModelNameClass::Valid(mid)) => mid,
        _ => "Unknown".to_string(),
    };
    Some(GenerationEvent {
        model,
        uncached_input_tokens,
        output_tokens: w.out_tok,
        cached_tokens: w.cached_tok,
        total_tokens,
        timestamp_seconds,
    })
}

pub(super) fn decode_live_record(
    source_key: &str,
    generation_idx: i64,
    blob: Option<&[u8]>,
    step_info: StepGenInfo,
    archived_override: Option<&GenerationEvent>,
) -> Option<InternalCallRecord> {
    let parsed_opt = blob.map(parse_outer_blob);
    let base_ev = match archived_override {
        Some(arch) => arch.clone(),
        None => {
            let parsed = parsed_opt.as_ref()?.as_ref().ok()?;
            if !parsed.wrapped_valid {
                return None;
            }
            build_generation_event(&parsed.wrapped, step_info.timestamp)?
        }
    };
    if jiff::Timestamp::from_second(base_ev.timestamp_seconds).is_err() {
        return None;
    }
    let (ttft_seconds, duration_seconds, output_tps, status) = match parsed_opt {
        Some(Ok(parsed)) => {
            let st = classify_step_status_from_flag(step_info.status, parsed.has_error);
            let (t, dur, tps) = if parsed.wrapped_valid {
                decode_wrapped_timings(&parsed.wrapped, is_tps_eligible_status(st))
            } else {
                (None, None, None)
            };
            (t, dur, tps, st)
        }
        Some(Err(_)) => (None, None, None, StatsCallStatus::Error),
        None => (None, None, None, StatsCallStatus::Archived),
    };
    Some(InternalCallRecord {
        source_key: source_key.to_string(),
        generation_idx,
        timestamp_seconds: base_ev.timestamp_seconds,
        model: base_ev.model,
        uncached_input_tokens: base_ev.uncached_input_tokens,
        cached_tokens: base_ev.cached_tokens,
        output_tokens: base_ev.output_tokens,
        total_tokens: base_ev.total_tokens,
        ttft_seconds,
        duration_seconds,
        output_tps,
        status,
    })
}

pub(super) fn quantile_sorted(sorted: &[f64], q: f64) -> f64 {
    debug_assert!(!sorted.is_empty());
    let n = sorted.len();
    if n == 1 {
        return sorted[0];
    }
    let pos = q * (n - 1) as f64;
    let lower = pos.floor() as usize;
    let upper = pos.ceil() as usize;
    if lower >= upper {
        sorted[lower]
    } else {
        let weight = pos - lower as f64;
        sorted[lower] + (sorted[upper] - sorted[lower]) * weight
    }
}

pub(super) fn compute_quantiles(sorted: &[f64]) -> StatsQuantilesDto {
    let p10 = quantile_sorted(sorted, 0.10);
    let p50 = quantile_sorted(sorted, 0.50).max(p10);
    let p90 = quantile_sorted(sorted, 0.90).max(p50);
    StatsQuantilesDto { p10, p50, p90 }
}

pub(super) fn build_performance_dto(
    mut ttft_samples: Vec<f64>,
    mut tps_samples: Vec<f64>,
    model_count: usize,
    source_count: usize,
) -> Option<StatsPerformanceDto> {
    if ttft_samples.is_empty() {
        return None;
    }
    ttft_samples.sort_by(f64::total_cmp);
    tps_samples.sort_by(f64::total_cmp);
    Some(StatsPerformanceDto {
        sample_count: ttft_samples.len() as u64,
        model_count: model_count as u64,
        source_count: source_count as u64,
        ttft_seconds: compute_quantiles(&ttft_samples),
        output_tps: compute_quantiles(&tps_samples),
    })
}
