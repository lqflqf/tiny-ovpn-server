//! DB worker: one thread that owns the DB connection of the daemon.
//!
//! The async tasks of the daemon send jobs to this thread. The thread runs the
//! jobs one at a time, in the order that they arrive. Thus a slow DB operation
//! does not stop the async runtime, and the DB operations for one client occur
//! in the order of its management events.

use anyhow::{Context, Result, anyhow};
use rusqlite::Connection;
use tokio::sync::{mpsc, oneshot};

/// Maximum number of jobs in the queue. When the queue is full, the callers
/// wait.
const QUEUE: usize = 1024;

type Job = Box<dyn FnOnce(&Connection) + Send>;

/// Handle to the DB thread. The thread stops when all handles are dropped.
#[derive(Clone)]
pub struct DbWorker {
    tx: mpsc::Sender<Job>,
}

impl DbWorker {
    /// Start the DB thread with the connection.
    pub fn start(conn: Connection) -> Result<Self> {
        let (tx, mut rx) = mpsc::channel::<Job>(QUEUE);
        std::thread::Builder::new()
            .name("tovpn-db".into())
            .spawn(move || {
                while let Some(job) = rx.blocking_recv() {
                    job(&conn);
                }
            })
            .context("cannot start the DB thread")?;
        Ok(Self { tx })
    }

    /// Run `f` on the DB thread and wait for its result.
    pub async fn call<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
    {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Box::new(move |conn| {
                if tx.send(f(conn)).is_err() {
                    tracing::debug!("the caller of a DB job stopped waiting");
                }
            }))
            .await
            .map_err(|_| anyhow!("the DB thread stopped"))?;
        rx.await.map_err(|_| anyhow!("the DB thread stopped"))?
    }

    /// Run `f` on the DB thread, but do not wait for its result. Log an error
    /// with `what`, for example "close the session". Wait only if the queue
    /// is full.
    pub async fn submit<F>(&self, what: &'static str, f: F)
    where
        F: FnOnce(&Connection) -> Result<()> + Send + 'static,
    {
        let job: Job = Box::new(move |conn| {
            if let Err(e) = f(conn) {
                tracing::warn!("cannot {what}: {e:#}");
            }
        });
        if self.tx.send(job).await.is_err() {
            tracing::warn!("cannot {what}: the DB thread stopped");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn jobs_run_in_order() {
        let db = DbWorker::start(Connection::open_in_memory().unwrap()).unwrap();
        db.call(|c| Ok(c.execute_batch("CREATE TABLE t (v INTEGER)")?))
            .await
            .unwrap();
        for v in 0..20 {
            db.submit("insert", move |c| {
                c.execute("INSERT INTO t (v) VALUES (?1)", [v])?;
                Ok(())
            })
            .await;
        }
        let got: Vec<i64> = db
            .call(|c| {
                let mut stmt = c.prepare("SELECT v FROM t ORDER BY rowid")?;
                let rows = stmt.query_map([], |r| r.get(0))?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await
            .unwrap();
        assert_eq!(got, (0..20).collect::<Vec<_>>());
        let err = db.call(|_| -> Result<()> { Err(anyhow!("boom")) }).await;
        assert_eq!(err.unwrap_err().to_string(), "boom");
    }
}
