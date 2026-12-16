#[tokio::main]
async fn main() {
    if let Err(error) = yutani::cli::run().await {
        eprintln!("yutani: {error:#}");
        std::process::exit(1);
    }
}
