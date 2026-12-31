use downpour::{
    ControlToken, DownloadConfig, Downloader, FileDownloadRequest, ProgressTracker, Url, UrlPolicy,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = Url::parse("https://example.com/archive.bin")?;
    let policy = UrlPolicy::builder()
        .allow_origin_str("https://example.com")?
        .build()?;
    let downloader = Downloader::new(policy, DownloadConfig::default())?;

    let request = FileDownloadRequest::new([url], "archive.bin.part", "archive.bin")
        .with_max_total_bytes(512 * 1024 * 1024);
    let control = ControlToken::new();
    let progress = ProgressTracker::new();
    let mut updates = progress.subscribe();
    let download = downloader.download_file(&request, &control, &progress);
    tokio::pin!(download);

    let report = loop {
        tokio::select! {
            result = &mut download => break result?,
            changed = updates.changed() => {
                if changed.is_ok() {
                    let snapshot = *updates.borrow_and_update();
                    println!(
                        "{:?}: {} / {} bytes",
                        snapshot.stage, snapshot.completed_bytes, snapshot.total_bytes
                    );
                }
            }
        }
    };

    println!("{} bytes, digest {}", report.total_bytes, report.digest);
    Ok(())
}
