fn main() {
    let args = std::env::args().len();
    if args == 1 {
        if let Err(err) = algo_vanity::gui::run() {
            eprintln!("Could not open the window: {err}");
            eprintln!("Pass a pattern to use the command line, for example: algo-vanity-rs ALGO");
        }
        return;
    }
    algo_vanity::run_cli();
}
