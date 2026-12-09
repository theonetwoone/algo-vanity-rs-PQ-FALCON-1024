#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

fn main() {
    if let Err(err) = algo_vanity::gui::run() {
        let _ = std::fs::write(
            "algo-vanity-gui-error.txt",
            format!("Could not open the window: {err}\n"),
        );
    }
}
