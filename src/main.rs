#[cfg(target_os = "linux")]
mod app;
#[cfg(target_os = "linux")]
mod cli;
#[cfg(target_os = "linux")]
mod config;
#[cfg(target_os = "linux")]
mod federation;
#[cfg(target_os = "linux")]
mod geoip;
#[cfg(target_os = "linux")]
mod native_pairing;
#[cfg(target_os = "linux")]
mod policy;
#[cfg(target_os = "linux")]
mod rule_tasks;
#[cfg(target_os = "linux")]
mod rules;
#[cfg(target_os = "linux")]
mod service;
#[cfg(target_os = "linux")]
mod store;
#[cfg(target_os = "linux")]
mod subscriptions;
#[cfg(target_os = "linux")]
mod terminal;
#[cfg(target_os = "linux")]
mod vault;

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("FTL Nav Hub runs on Linux.");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
#[tokio::main(worker_threads = 2)]
async fn main() {
    if let Err(error) = cli::run().await {
        eprintln!("Hub: {error}");
        std::process::exit(1);
    }
}
