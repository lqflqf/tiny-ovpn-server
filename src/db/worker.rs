//! DB worker: one thread that owns the DB connection of the daemon.
//!
//! The async tasks of the daemon send jobs to this thread. The thread runs the
//! jobs one at a time, in the order that they arrive. Thus a slow DB operation
//! does not stop the async runtime, and the DB operations for one client occur
//! in the order of its management events.

use anyhow::{Context, Result, anyhow};
use rusqlite::Connection;
use tokio::sync::mpsc::error::TrySendError;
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

    /// Run `f` on the DB thread and wait for its result. If the queue is
    /// full, wait until it has space.
    pub async fn call<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
    {
        let (job, rx) = job_with_result(f);
        self.tx
            .send(job)
            .await
            .map_err(|_| anyhow!("the DB thread stopped"))?;
        receive(rx).await
    }

    /// Put `f` in the queue at once, without a wait, and give a receiver for
    /// its result ([`receive`]). Thus the jobs that one task puts in the queue
    /// with `enqueue` and [`Self::submit`] run in that order. Return an error
    /// if the queue is full.
    pub fn enqueue<T, F>(&self, f: F) -> Result<oneshot::Receiver<Result<T>>>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
    {
        let (job, rx) = job_with_result(f);
        self.tx.try_send(job).map_err(queue_error)?;
        Ok(rx)
    }

    /// Put `f` in the queue at once, without a wait, and do not wait for its
    /// result. Log an error with `what`, for example "close the session". If
    /// the queue is full, the job is not done: return false.
    pub fn submit<F>(&self, what: &'static str, f: F) -> bool
    where
        F: FnOnce(&Connection) -> Result<()> + Send + 'static,
    {
        let job: Job = Box::new(move |conn| {
            if let Err(e) = f(conn) {
                tracing::warn!("cannot {what}: {e:#}");
            }
        });
        match self.tx.try_send(job) {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!("cannot {what}: {:#}", queue_error(e));
                false
            }
        }
    }
}

/// Wait for the result of a job from [`DbWorker::enqueue`].
pub async fn receive<T>(rx: oneshot::Receiver<Result<T>>) -> Result<T> {
    rx.await.map_err(|_| anyhow!("the DB thread stopped"))?
}

fn job_with_result<T, F>(f: F) -> (Job, oneshot::Receiver<Result<T>>)
where
    T: Send + 'static,
    F: FnOnce(&Connection) -> Result<T> + Send + 'static,
{
    let (tx, rx) = oneshot::channel();
    let job: Job = Box::new(move |conn| {
        if tx.send(f(conn)).is_err() {
            tracing::debug!("the caller of a DB job stopped waiting");
        }
    });
    (job, rx)
}

fn queue_error(e: TrySendError<Job>) -> anyhow::Error {
    match e {
        TrySendError::Full(_) => anyhow!("the DB queue is full"),
        TrySendError::Closed(_) => anyhow!("the DB thread stopped"),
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
            });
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

    /// `enqueue` does not wait: it fails if the queue is full.
    #[tokio::test]
    async fn enqueue_fails_when_the_queue_is_full() {
        let db = DbWorker::start(Connection::open_in_memory().unwrap()).unwrap();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let blocked = db
            .enqueue(move |_| {
                wait.recv()?;
                Ok(())
            })
            .unwrap();
        // The thread can take the first job from the queue before it blocks.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut queued = Vec::new();
        for _ in 0..QUEUE {
            queued.push(db.enqueue(|_| Ok(1)).unwrap());
        }
        let err = db.enqueue(|_| Ok(1)).unwrap_err();
        assert_eq!(err.to_string(), "the DB queue is full");
        release.send(()).unwrap();
        receive(blocked).await.unwrap();
        for rx in queued {
            assert_eq!(receive(rx).await.unwrap(), 1);
        }
    }
}
