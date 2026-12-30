use std::time::Duration;

use smux_shaped::{
    Config as SmuxConfig, DEFAULT_MAX_FRAME_SIZE, DEFAULT_MAX_RECEIVE_BUFFER,
    ShapingConfig as SmuxShapingConfig, Version as SmuxVersion,
};

/// Build a validated `smux_shaped::Config` shared by server and client modes.
///
/// Uses defensive bounds clamping so it never panics even if invoked with
/// unvalidated shaping parameters.
pub fn build_smux_config(
    version: SmuxVersion,
    idle_timeout_secs: u64,
    stream_buffer: usize,
    shaping: SmuxShapingConfig,
) -> SmuxConfig {
    let clamped_stream_buf = stream_buffer.clamp(65_536, i32::MAX as usize);
    let max_receive_buffer = clamped_stream_buf
        .max(DEFAULT_MAX_RECEIVE_BUFFER)
        .min(i32::MAX as usize);
    let (max_frame_size, out_shaping) = if shaping.frame_randomization_enabled() {
        let min_frame = shaping.frame_min.clamp(1, usize::from(u16::MAX));
        let max_frame = shaping.frame_max.clamp(min_frame, usize::from(u16::MAX));
        (
            max_frame.max(DEFAULT_MAX_FRAME_SIZE).min(usize::from(u16::MAX)),
            SmuxShapingConfig {
                frame_min: min_frame,
                frame_max: max_frame,
                keepalive_jitter: shaping.keepalive_jitter,
            },
        )
    } else {
        (
            DEFAULT_MAX_FRAME_SIZE,
            SmuxShapingConfig {
                frame_min: 0,
                frame_max: 0,
                keepalive_jitter: shaping.keepalive_jitter,
            },
        )
    };
    let (keepalive_disabled, keepalive_interval, keepalive_timeout) = if idle_timeout_secs == 0 {
        (true, Duration::from_secs(10), Duration::from_secs(30))
    } else {
        let interval = (idle_timeout_secs / 3).clamp(1, 10);
        (false, Duration::from_secs(interval), Duration::from_secs(interval * 3))
    };
    SmuxConfig {
        version,
        keepalive_disabled,
        keepalive_interval,
        keepalive_timeout,
        max_frame_size,
        max_receive_buffer,
        max_stream_buffer: clamped_stream_buf,
        shaping: out_shaping,
        ..Default::default()
    }
}
