use std::time::Duration;

#[derive(Debug, Clone, Copy)]
pub struct SecurityLimits {
    pub max_input_file_bytes: u64,
    pub max_archive_uncompressed_bytes: u64,
    pub max_archive_depth: usize,
    pub max_archive_entries: usize,
    pub max_archive_compression_ratio: u64,
    pub tool_timeout: Duration,
    pub tool_max_output_bytes: usize,
    pub tool_max_memory_bytes: usize,
    pub max_concurrent_analyses: usize,
    pub ai_timeout: Duration,
    pub max_ai_tool_calls: usize,
}

impl Default for SecurityLimits {
    fn default() -> Self {
        Self {
            max_input_file_bytes: 2 * 1024 * 1024 * 1024, // 2 GiB (streaming hash + bounded static checks)
            max_archive_uncompressed_bytes: 2 * 1024 * 1024 * 1024, // 2 GiB
            max_archive_depth: 4,
            max_archive_entries: 5_000,
            max_archive_compression_ratio: 150,
            tool_timeout: Duration::from_secs(75),
            tool_max_output_bytes: 16 * 1024 * 1024, // 16 MB stdout/stderr cap
            tool_max_memory_bytes: 1024 * 1024 * 1024,
            max_concurrent_analyses: 2,
            ai_timeout: Duration::from_secs(150),
            max_ai_tool_calls: 12,
        }
    }
}
