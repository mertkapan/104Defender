use anyhow::Result;
use defender_104_lib::mcp::server::DefenderMcpServer;
use defender_104_lib::storage::Database;
use rmcp::{transport::stdio, ServiceExt};
use std::path::PathBuf;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    let db_path = std::env::var("DEFENDER104_DB_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let base = std::env::var("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("."));
            base.join("com.defender104.app").join("104defender.db")
        });

    eprintln!(
        "[104defender-mcp] Starting local STDIO MCP server (db={})",
        db_path.display()
    );
    let db = Arc::new(Database::open(&db_path)?);
    let server = DefenderMcpServer::new(db);
    server.serve(stdio()).await?.waiting().await?;
    Ok(())
}
