use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use super::limits::SecurityLimits;
use super::permissions::{validate_arg_no_shell_injection, AllowedTool};

#[derive(Debug, Error)]
pub enum ProcessRunnerError {
    #[error("Failed to spawn process {tool}: {reason}")]
    SpawnFailed { tool: String, reason: String },
    #[error("Process {tool} timed out after {secs}s")]
    TimedOut { tool: String, secs: u64 },
    #[error("Process {tool} cancelled by user")]
    Cancelled { tool: String },
    #[error("Invalid argument for {tool}: {reason}")]
    InvalidArgument { tool: String, reason: String },
    #[error("I/O error while reading output of {tool}: {reason}")]
    IoError { tool: String, reason: String },
}

#[derive(Debug, Clone)]
pub struct ProcessOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

#[derive(Debug, Clone)]
pub struct ProcessByteOutput {
    pub exit_code: Option<i32>,
    pub stdout_bytes: Vec<u8>,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

pub struct SecureProcessRequest<'a> {
    pub tool: AllowedTool,
    pub executable: &'a Path,
    pub args: &'a [String],
    pub working_dir: &'a Path,
    pub timeout: Duration,
    pub max_output_bytes: usize,
    pub max_memory_bytes: usize,
    pub clear_sensitive_env: bool,
    pub cancel: CancellationToken,
}

#[cfg(windows)]
mod win_job {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    };

    pub struct JobGuard(HANDLE);

    unsafe impl Send for JobGuard {}
    unsafe impl Sync for JobGuard {}

    impl JobGuard {
        pub fn create_with_limits(max_memory_bytes: usize) -> Option<Self> {
            unsafe {
                let job = CreateJobObjectW(None, None).ok()?;
                let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                    | JOB_OBJECT_LIMIT_PROCESS_MEMORY
                    | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                info.BasicLimitInformation.ActiveProcessLimit = 8;
                info.ProcessMemoryLimit = max_memory_bytes;

                let ok = SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                if ok.is_err() {
                    let _ = CloseHandle(job);
                    return None;
                }
                Some(Self(job))
            }
        }

        pub fn assign(&self, child: &tokio::process::Child) {
            if let Some(raw) = child.raw_handle() {
                unsafe {
                    let proc_handle = HANDLE(raw as _);
                    let _ = AssignProcessToJobObject(self.0, proc_handle);
                }
            }
            let _ = child.as_raw_handle_compat();
        }

        pub fn terminate_all(&self) {
            unsafe {
                let _ = TerminateJobObject(self.0, 1);
            }
        }
    }

    trait ChildCompat {
        fn as_raw_handle_compat(&self) -> Option<usize>;
    }

    impl ChildCompat for tokio::process::Child {
        fn as_raw_handle_compat(&self) -> Option<usize> {
            self.raw_handle().map(|h| h as usize)
        }
    }

    impl Drop for JobGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = TerminateJobObject(self.0, 1);
                let _ = CloseHandle(self.0);
            }
        }
    }
}

async fn read_capped_bytes<R: AsyncRead + Unpin>(
    mut reader: R,
    cap: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    let mut chunk = [0u8; 8192];
    let mut truncated = false;
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        let remaining = cap.saturating_sub(buf.len());
        if remaining > 0 {
            let to_copy = remaining.min(n);
            buf.extend_from_slice(&chunk[..to_copy]);
            if to_copy < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }
    Ok((buf, truncated))
}

async fn read_capped<R: AsyncRead + Unpin>(
    reader: R,
    cap: usize,
) -> std::io::Result<(String, bool)> {
    let (buf, truncated) = read_capped_bytes(reader, cap).await?;
    Ok((String::from_utf8_lossy(&buf).into_owned(), truncated))
}

pub struct SecureProcessRunner {
    pub limits: SecurityLimits,
}

impl SecureProcessRunner {
    pub fn new(limits: SecurityLimits) -> Self {
        Self { limits }
    }

    pub async fn run(
        &self,
        req: SecureProcessRequest<'_>,
    ) -> Result<ProcessOutput, ProcessRunnerError> {
        let out = self.run_bytes(req).await?;
        Ok(ProcessOutput {
            exit_code: out.exit_code,
            stdout: String::from_utf8_lossy(&out.stdout_bytes).into_owned(),
            stderr: out.stderr,
            stdout_truncated: out.stdout_truncated,
            stderr_truncated: out.stderr_truncated,
        })
    }

    pub async fn run_bytes(
        &self,
        req: SecureProcessRequest<'_>,
    ) -> Result<ProcessByteOutput, ProcessRunnerError> {
        let tool_name = req.tool.id().to_string();
        for arg in req.args {
            validate_arg_no_shell_injection(arg).map_err(|e| {
                ProcessRunnerError::InvalidArgument {
                    tool: tool_name.clone(),
                    reason: e.to_string(),
                }
            })?;
        }

        let mut cmd = build_sanitized_command(
            req.executable,
            req.args,
            req.working_dir,
            req.clear_sensitive_env,
        );
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().map_err(|e| ProcessRunnerError::SpawnFailed {
            tool: tool_name.clone(),
            reason: e.to_string(),
        })?;

        #[cfg(windows)]
        let job = win_job::JobGuard::create_with_limits(req.max_memory_bytes);
        #[cfg(windows)]
        if let Some(ref j) = job {
            j.assign(&child);
        }

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| ProcessRunnerError::IoError {
                tool: tool_name.clone(),
                reason: "Missing stdout pipe".to_string(),
            })?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| ProcessRunnerError::IoError {
                tool: tool_name.clone(),
                reason: "Missing stderr pipe".to_string(),
            })?;

        let cap = req.max_output_bytes;
        let out_handle = tokio::spawn(read_capped_bytes(stdout, cap));
        let err_handle = tokio::spawn(read_capped(stderr, cap));

        enum WaitOutcome {
            Exited(Result<std::process::ExitStatus, std::io::Error>),
            Cancelled,
            TimedOut,
        }

        let outcome = tokio::select! {
            _ = req.cancel.cancelled() => WaitOutcome::Cancelled,
            _ = tokio::time::sleep(req.timeout) => WaitOutcome::TimedOut,
            res = child.wait() => WaitOutcome::Exited(res),
        };

        let status = match outcome {
            WaitOutcome::Cancelled => {
                #[cfg(windows)]
                if let Some(ref j) = job {
                    j.terminate_all();
                }
                let _ = child.kill().await;
                return Err(ProcessRunnerError::Cancelled { tool: tool_name });
            }
            WaitOutcome::TimedOut => {
                #[cfg(windows)]
                if let Some(ref j) = job {
                    j.terminate_all();
                }
                let _ = child.kill().await;
                return Err(ProcessRunnerError::TimedOut {
                    tool: tool_name,
                    secs: req.timeout.as_secs(),
                });
            }
            WaitOutcome::Exited(res) => res.map_err(|e| ProcessRunnerError::IoError {
                tool: tool_name.clone(),
                reason: e.to_string(),
            })?,
        };

        let (stdout_bytes, stdout_truncated) = out_handle
            .await
            .map_err(|e| ProcessRunnerError::IoError {
                tool: tool_name.clone(),
                reason: e.to_string(),
            })?
            .map_err(|e| ProcessRunnerError::IoError {
                tool: tool_name.clone(),
                reason: e.to_string(),
            })?;

        let (stderr_str, stderr_truncated) = err_handle
            .await
            .map_err(|e| ProcessRunnerError::IoError {
                tool: tool_name.clone(),
                reason: e.to_string(),
            })?
            .map_err(|e| ProcessRunnerError::IoError {
                tool: tool_name.clone(),
                reason: e.to_string(),
            })?;

        Ok(ProcessByteOutput {
            exit_code: status.code(),
            stdout_bytes,
            stderr: stderr_str,
            stdout_truncated,
            stderr_truncated,
        })
    }

    pub async fn run_streaming_lines<F>(
        &self,
        req: SecureProcessRequest<'_>,
        mut on_line: F,
    ) -> Result<ProcessOutput, ProcessRunnerError>
    where
        F: FnMut(&str) + Send,
    {
        let tool_name = req.tool.id().to_string();
        for arg in req.args {
            validate_arg_no_shell_injection(arg).map_err(|e| {
                ProcessRunnerError::InvalidArgument {
                    tool: tool_name.clone(),
                    reason: e.to_string(),
                }
            })?;
        }

        let mut cmd = build_sanitized_command(
            req.executable,
            req.args,
            req.working_dir,
            req.clear_sensitive_env,
        );
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().map_err(|e| ProcessRunnerError::SpawnFailed {
            tool: tool_name.clone(),
            reason: e.to_string(),
        })?;

        #[cfg(windows)]
        let job = win_job::JobGuard::create_with_limits(req.max_memory_bytes);
        #[cfg(windows)]
        if let Some(ref j) = job {
            j.assign(&child);
        }

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| ProcessRunnerError::IoError {
                tool: tool_name.clone(),
                reason: "Missing stdout pipe".to_string(),
            })?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| ProcessRunnerError::IoError {
                tool: tool_name.clone(),
                reason: "Missing stderr pipe".to_string(),
            })?;

        let err_cap = req.max_output_bytes;
        let err_handle = tokio::spawn(read_capped(stderr, err_cap));
        let mut reader = BufReader::new(stdout).lines();
        let mut collected = String::new();
        let mut stdout_truncated = false;

        let deadline = tokio::time::sleep(req.timeout);
        tokio::pin!(deadline);

        loop {
            tokio::select! {
                _ = req.cancel.cancelled() => {
                    #[cfg(windows)]
                    if let Some(ref j) = job {
                        j.terminate_all();
                    }
                    let _ = child.kill().await;
                    return Err(ProcessRunnerError::Cancelled { tool: tool_name });
                }
                _ = &mut deadline => {
                    #[cfg(windows)]
                    if let Some(ref j) = job {
                        j.terminate_all();
                    }
                    let _ = child.kill().await;
                    return Err(ProcessRunnerError::TimedOut {
                        tool: tool_name,
                        secs: req.timeout.as_secs(),
                    });
                }
                line_res = reader.next_line() => {
                    match line_res {
                        Ok(Some(line)) => {
                            on_line(&line);
                            if collected.len() + line.len() < req.max_output_bytes {
                                collected.push_str(&line);
                                collected.push('\n');
                            } else {
                                stdout_truncated = true;
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            return Err(ProcessRunnerError::IoError {
                                tool: tool_name,
                                reason: e.to_string(),
                            });
                        }
                    }
                }
            }
        }

        let status = child
            .wait()
            .await
            .map_err(|e| ProcessRunnerError::IoError {
                tool: tool_name.clone(),
                reason: e.to_string(),
            })?;
        let (stderr_str, stderr_truncated) = err_handle
            .await
            .map_err(|e| ProcessRunnerError::IoError {
                tool: tool_name.clone(),
                reason: e.to_string(),
            })?
            .map_err(|e| ProcessRunnerError::IoError {
                tool: tool_name.clone(),
                reason: e.to_string(),
            })?;

        Ok(ProcessOutput {
            exit_code: status.code(),
            stdout: collected,
            stderr: stderr_str,
            stdout_truncated,
            stderr_truncated,
        })
    }
}

fn build_sanitized_command(
    executable: &Path,
    args: &[String],
    working_dir: &Path,
    clear_sensitive_env: bool,
) -> Command {
    // Handle Windows .cmd/.bat wrappers safely only if executable ends with .cmd
    let ext = executable
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut cmd = if ext == "cmd" || ext == "bat" {
        let mut c = Command::new("cmd.exe");
        c.arg("/C").arg(executable);
        c
    } else {
        Command::new(executable)
    };
    cmd.args(args);
    cmd.current_dir(working_dir);
    if clear_sensitive_env {
        for var in [
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GEMINI_API_KEY",
            "VT_API_KEY",
            "OPENROUTER_API_KEY",
            "DEEPSEEK_API_KEY",
        ] {
            cmd.env_remove(var);
        }
    }
    cmd
}

#[allow(dead_code)]
pub fn verify_tool_sha256(path: &PathBuf) -> Result<String, std::io::Error> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}
