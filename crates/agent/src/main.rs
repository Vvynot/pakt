#[cfg(target_os="linux")]
mod ingress;
mod projection;
mod query;
mod service;
mod storage;
mod wire;

fn main() -> std::process::ExitCode {
    match wire::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("protocol-analyzer-agent: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
