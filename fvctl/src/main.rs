//! `fvctl`: every client command of the management API (`fvctl daemon` is not part of this build).

fn main() {
    std::process::exit(fvctl::cli::run(std::env::args().skip(1), &[]))
}
