use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use downpour::{
    Bytes, DownloadError, DownloadErrorKind, ObjectBatchOptions, ObjectConsumer, ObjectFetcher,
    ProgressTracker, run_object_batch,
};

struct MemoryFetcher {
    objects: Arc<[Bytes]>,
}

impl ObjectFetcher for MemoryFetcher {
    fn fetch(
        &self,
        index: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Bytes, DownloadError>> + Send + '_>> {
        let object = self.objects.get(index).cloned();
        Box::pin(async move {
            object.ok_or_else(|| {
                DownloadError::new(DownloadErrorKind::Input, "example_index_out_of_range")
            })
        })
    }
}

struct CollectConsumer {
    outputs: Arc<Mutex<BTreeMap<usize, Vec<u8>>>>,
}

impl ObjectConsumer for CollectConsumer {
    fn consume(
        &self,
        index: usize,
        bytes: Bytes,
    ) -> Pin<Box<dyn Future<Output = Result<(), DownloadError>> + Send + '_>> {
        let outputs = Arc::clone(&self.outputs);
        Box::pin(async move {
            let mut outputs = outputs.lock().map_err(|_| {
                DownloadError::new(DownloadErrorKind::Internal, "example_output_lock_poisoned")
            })?;
            outputs.insert(index, bytes.to_vec());
            Ok(())
        })
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let objects: Arc<[Bytes]> = vec![
        Bytes::from_static(b"alpha"),
        Bytes::from_static(b"bravo"),
        Bytes::from_static(b"charlie"),
    ]
    .into();
    let outputs = Arc::new(Mutex::new(BTreeMap::new()));

    let report = run_object_batch(
        MemoryFetcher {
            objects: Arc::clone(&objects),
        },
        CollectConsumer {
            outputs: Arc::clone(&outputs),
        },
        objects.len(),
        ObjectBatchOptions { max_in_flight: 2 },
        downpour::ControlToken::new(),
        ProgressTracker::new(),
    )
    .await?;

    println!(
        "completed {} objects ({} bytes), stored {} outputs",
        report.completed_objects,
        report.completed_bytes,
        outputs.lock().expect("example output lock").len()
    );
    Ok(())
}
