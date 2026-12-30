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

    let request = FileDownloadRequest::new([url], "archive.bin.part", "archive.bin");
    let control = ControlToken::new();
    let progress = ProgressTracker::new();

    let report = downloader
        .download_file(&request, &control, &progress)
        .await?;
    println!("{} bytes, digest {}", report.total_bytes, report.digest);
    Ok(())
}
