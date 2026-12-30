//! `ferrovisor`: the installation tool (see the module `ferrovisor::install`).
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(ferrovisor::install::main(&args));
}
