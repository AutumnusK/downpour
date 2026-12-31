use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use downpour::{
    Bytes, ControlToken, DownloadConfig, DownloadError, DownloadErrorKind, Downloader, HeaderMap,
    HttpObjectSpec, ObjectBatchOptions, ObjectConsumer, ProgressTracker, Url, UrlPolicy,
};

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
    // Replace these URLs with resources from one allowed origin.
    let specs = vec![
        HttpObjectSpec::new(
            Url::parse("https://example.com/objects/a.bin")?,
            HeaderMap::new(),
            1024 * 1024,
        )?,
        HttpObjectSpec::new(
            Url::parse("https://example.com/objects/b.bin")?,
            HeaderMap::new(),
            1024 * 1024,
        )?,
    ];
    let policy = UrlPolicy::builder()
        .allow_origin_str("https://example.com")?
        .build()?;
    let downloader = Downloader::new(policy, DownloadConfig::default())?;
    let outputs = Arc::new(Mutex::new(BTreeMap::new()));
    let control = ControlToken::new();
    let progress = ProgressTracker::new();

    let report = downloader
        .download_objects(
            specs,
            CollectConsumer {
                outputs: Arc::clone(&outputs),
            },
            ObjectBatchOptions { max_in_flight: 4 },
            &control,
            &progress,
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
