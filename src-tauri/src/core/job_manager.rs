use std::collections::HashMap;
use std::sync::Mutex;
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub struct JobManager {
    tokens: Mutex<HashMap<String, CancellationToken>>,
}

impl JobManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, analysis_id: &str) -> CancellationToken {
        let token = CancellationToken::new();
        let mut guard = self.tokens.lock().expect("job manager lock");
        guard.insert(analysis_id.to_string(), token.clone());
        token
    }

    pub fn cancel(&self, analysis_id: &str) -> bool {
        let guard = self.tokens.lock().expect("job manager lock");
        if let Some(token) = guard.get(analysis_id) {
            token.cancel();
            true
        } else {
            false
        }
    }

    pub fn unregister(&self, analysis_id: &str) {
        let mut guard = self.tokens.lock().expect("job manager lock");
        guard.remove(analysis_id);
    }
}
